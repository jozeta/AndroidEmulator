//! Device operations on top of [`Adb`]: install, apps, files, processes, root
//! and streaming `exec-out`. Device output is untrusted: lossy, capped, and
//! remote paths and package names are validated before anything is spawned.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    Adb, AdbError, AppOpMode, Capture, DRAIN_GRACE, Exec, FileEntry, PackageInfo, ProcessInfo,
    RecentEntry, STDERR_IN_ERROR_CAP, device_argv, dropped_ls_rows, install_failure_reason,
    parse_apk_paths, parse_ls_la, parse_package_list, parse_ps, parse_recent_ls, trim_to,
    valid_app_op, valid_package_name, valid_permission, validate_serial,
};

const INSTALL_TIMEOUT: Duration = Duration::from_secs(300);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(600);
/// Longest wait for `dumpsys package`.
const MAX_APP_OPS_BYTES: usize = 256 * 1024;
const DUMP_TIMEOUT: Duration = Duration::from_secs(30);
const WAIT_FOR_DEVICE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest remote path accepted.
const MAX_REMOTE_PATH: usize = 4096;
/// Most packages, processes or directory entries returned.
pub const MAX_ITEMS: usize = 5000;
const MAX_REASON: usize = 200;
/// Most apps [`Adb::packages_with_versions`] returns.
pub const MAX_APP_ROWS: usize = 2_000;
/// Lines of `pm list packages` output read at most per listing.
const MAX_APP_LINES: usize = 20_000;

/// One installed app as `pm list packages -U --show-versioncode` names it:
/// the package, its version code and first uid when they parse, and whether
/// it came from the system listing (`-s`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppVersionRow {
    pub package: String,
    pub version_code: Option<u64>,
    pub uid: Option<u32>,
    pub system: bool,
}

/// The apps in `pm list packages -U --show-versioncode` output
/// (`package:<name> versionCode:<n> uid:<n>[,<n>…]`, the fields in any
/// order). Hostile text: a line whose name isn't a valid package name is
/// skipped, a field that doesn't parse is left unknown, and at most
/// [`MAX_APP_LINES`] lines are read.
pub fn parse_packages_with_versions(text: &str, system: bool) -> Vec<AppVersionRow> {
    fn number<T: std::str::FromStr>(s: &str) -> Option<T> {
        (!s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    }
    let mut out = Vec::new();
    for line in text.lines().take(MAX_APP_LINES) {
        let (mut package, mut version_code, mut uid) = (None, None, None);
        for word in line.split_whitespace() {
            if let Some(name) = word.strip_prefix("package:") {
                package = Some(name);
            } else if let Some(v) = word.strip_prefix("versionCode:") {
                version_code = number(v);
            } else if let Some(u) = word.strip_prefix("uid:") {
                uid = number(u.split(',').next().unwrap_or_default());
            }
        }
        let Some(name) = package.filter(|p| valid_package_name(p)) else {
            continue;
        };
        out.push(AppVersionRow {
            package: name.to_owned(),
            version_code,
            uid,
            system,
        });
    }
    out
}

/// Output of [`Adb::exec_out_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CappedOutput {
    /// At most `cap` bytes.
    pub bytes: Vec<u8>,
    /// More output was available than `cap`; the command was stopped.
    pub truncated: bool,
}

/// A device report read up to a cap, as lossy UTF-8 text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CappedText {
    pub text: String,
    /// The report was longer than the cap: what is missing was left out.
    pub cut: bool,
}

impl From<CappedOutput> for CappedText {
    fn from(out: CappedOutput) -> Self {
        CappedText {
            text: String::from_utf8_lossy(&out.bytes).into_owned(),
            cut: out.truncated,
        }
    }
}

/// How much a transfer from the device may write on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferLimits {
    /// Most bytes written.
    pub max_bytes: u64,
    /// The transfer stops when less than this is free on the volume.
    pub min_free: u64,
    /// The transfer stops with `Stalled` when no byte arrives for this long
    /// (`None`: no such limit, for streams that may pause, like a bug report).
    pub idle: Option<Duration>,
}

impl TransferLimits {
    /// 2 GiB at most, and stop when less than 1 GiB is free.
    pub const DEFAULT: TransferLimits = TransferLimits {
        max_bytes: 2 * 1024 * 1024 * 1024,
        min_free: aemu_platform::MIN_FREE_DISK,
        idle: None,
    };
}

/// What stopping a process came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    /// It ended after SIGTERM.
    Stopped,
    /// It ignored SIGTERM and ended after SIGKILL.
    Forced,
    /// It is still there after SIGKILL.
    StillRunning,
}

/// The longest wait for a process after SIGKILL.
const KILL_RECHECK: Duration = Duration::from_secs(1);

/// How often a running transfer's size and the free disk space are checked.
const WATCH_EVERY: Duration = Duration::from_millis(250);

/// Reads the free space of the volume holding a path.
pub type FreeSpace<'a> = &'a dyn Fn(&Path) -> std::io::Result<u64>;

/// Whether `written` bytes at `path` break `limits`.
fn over_limits(
    path: &Path,
    written: u64,
    limits: TransferLimits,
    free: FreeSpace<'_>,
) -> Result<(), AdbError> {
    if written > limits.max_bytes {
        return Err(AdbError::TooLarge {
            limit: limits.max_bytes,
        });
    }
    // A free space that can't be read counts as unsafe, not as plenty.
    match free(path) {
        Ok(free) if free >= limits.min_free => Ok(()),
        Ok(_) => Err(AdbError::DiskLow {
            min_free: limits.min_free,
        }),
        Err(_) => Err(AdbError::FreeSpaceUnknown),
    }
}

/// A directory listing, capped at 5 000 entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirListing {
    /// The entries (directories first, then by name).
    pub entries: Vec<FileEntry>,
    /// More entries existed than were returned.
    pub truncated: bool,
    /// Rows of the listing that could not be read (their columns were not
    /// the expected ones); they are missing from `entries`.
    pub hidden: usize,
}

/// Files found by [`Adb::find_recent`], capped at 5 000.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentListing {
    /// The files, newest first.
    pub entries: Vec<RecentEntry>,
    /// More files existed than were returned.
    pub truncated: bool,
    /// Rows that could not be read (see [`DirListing::hidden`]).
    pub hidden: usize,
}

/// Most minutes back [`Adb::find_recent`] looks: one week.
pub const MAX_RECENT_MINUTES: u32 = 10_080;

/// The device script of [`Adb::grep_secrets`]: `$1` is the folder, `$2` the
/// marker, the rest are the arguments `secrets::grep_args()` makes (`-i`, then
/// `-e <pattern>` pairs), which are joined into one newline-separated pattern.
/// The folder is entered with `cd -P` and its real path (`pwd -P`) is used; `/`,
/// `/proc`, `/sys` and `/dev` end the script with status 98 and an unopenable
/// folder with 97. The script then prints one frame, NUL, the resolved folder and
/// NUL, which the host requires (a shell that can't print it is not trusted
/// with "no findings"). `find -type f` (it doesn't follow links) hands the
/// files to one `sh`, which prints, for each file with a hit, a NUL, its path, a NUL and
/// `grep -n`'s rows (NULs are removed from them, so a file can't forge a frame);
/// errors go to `/dev/null`. `timeout 55` bounds the search where the device
/// has it. The marker and the exit status end the output.
const GREP_SCRIPT: &str = r#"d="$1"; m="$2"; shift 2
P=""
while [ $# -gt 0 ]; do
  if [ "$1" = -e ]; then
    if [ -z "$P" ]; then P=$2; else P="$P
$2"; fi
    shift
  fi
  shift
done
cd -P -- "$d" 2>/dev/null || { printf %s "${m}97"; exit 0; }
d=$(pwd -P)
case "$d" in /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) printf %s "${m}98"; exit 0;; esac
t=""; command -v timeout >/dev/null 2>&1 && t="timeout 55"
printf '\000%s\000' "$d"
$t find "$d" -type f -exec sh -c 'p=$1; shift; for f; do h=$(grep -InEi -e "$p" -- "$f" 2>/dev/null | tr -d "\000"); [ -n "$h" ] && printf "\000%s\000%s\n" "$f" "$h"; done; :' sh "$P" {} + 2>/dev/null
printf %s "$m$?""#;

/// The status [`GREP_SCRIPT`] ends with when the folder can't be entered.
pub const GREP_STATUS_NO_FOLDER: u32 = 97;
/// The status [`GREP_SCRIPT`] ends with when the folder is (or resolves to)
/// `/`, `/proc`, `/sys` or `/dev`.
pub const GREP_STATUS_REFUSED: u32 = 98;

/// Most output bytes of [`Adb::grep_secrets`] kept.
pub const GREP_CAP: usize = 1024 * 1024;
/// Longest [`Adb::grep_secrets`] runs.
pub const GREP_TIMEOUT: Duration = Duration::from_secs(60);

/// Removes a partly written file when dropped, unless disarmed. It also runs
/// when the future that owns it is cancelled.
struct RemoveOnDrop<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> RemoveOnDrop<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RemoveOnDrop<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Err(e) = std::fs::remove_file(self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, "could not remove a partly written file");
        }
    }
}

/// A remote path must be absolute, at most 4 096 bytes and free of NUL, CR
/// and LF. Being absolute also means it can never be read as an adb option.
pub fn validate_remote_path(p: &str) -> Result<(), AdbError> {
    let ok = p.starts_with('/') && p.len() <= MAX_REMOTE_PATH && !p.contains(['\0', '\r', '\n']);
    if ok {
        Ok(())
    } else {
        Err(AdbError::InvalidPath)
    }
}

/// A change to a device file (see [`Adb::fs_op`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsOp {
    /// `rm -rf -- <path>`.
    Delete(String),
    /// `mv -n -- <from> <to>` in the same folder; never replaces `to`.
    Rename { from: String, to: String },
    /// `mkdir -- <path>`.
    Mkdir(String),
    /// A new empty file `<path>` (`: > ./<name>`); never replaces anything.
    NewFile(String),
    /// Copy or move each item (an absolute path) into the folder `dest`,
    /// one `PASTE_SCRIPT` run per item in order, stopping at the first that
    /// fails (the ones before it are done). `replace` lists the names in
    /// `dest` the user confirmed for replacement (compared ignoring case):
    /// only an item whose name is in it removes a same-named item in `dest`
    /// first; any other such item is a refusal and nothing is removed.
    Paste {
        items: Vec<String>,
        dest: String,
        mode: PasteMode,
        replace: Vec<String>,
    },
}

/// Whether a paste copies or moves its items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteMode {
    /// `cp -a`: the items stay where they were.
    Copy,
    /// `mv`: the items leave the folder they came from.
    Move,
}

/// Why a paste stopped: `done` items were pasted, `item` (an absolute path;
/// `None` when the checks refused the whole paste) is the one that failed.
#[derive(Debug)]
pub struct PasteStop {
    pub done: usize,
    pub item: Option<String>,
    pub error: AdbError,
}

impl PasteMode {
    fn as_arg(self) -> &'static str {
        match self {
            PasteMode::Copy => "copy",
            PasteMode::Move => "move",
        }
    }
}

/// The components of an absolute `path` without empty parts, or `None` when
/// the path is not absolute or has a `.` or `..` part (those are never
/// resolved here: the device would resolve them against links we can't see).
fn plain_components(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix('/')?;
    let parts: Vec<&str> = rest.split('/').filter(|c| !c.is_empty()).collect();
    if parts.iter().any(|c| *c == "." || *c == "..") {
        return None;
    }
    Some(parts)
}

/// Whether the plain absolute path `c` is below the root of one of the
/// areas the file browser may change: shared storage, an app's own data
/// folder, and `/data/local/tmp`. The area roots themselves are not.
fn in_user_area(c: &[&str]) -> bool {
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match c {
        ["sdcard", _, ..]
        | ["storage", "self", "primary", _, ..]
        | ["data", "local", "tmp", _, ..] => true,
        ["storage", "emulated", n, _, ..] | ["data", "media", n, _, ..] => number(n),
        ["data", "data", pkg, _, ..] => valid_package_name(pkg),
        ["data", "user" | "user_de", n, pkg, _, ..] => number(n) && valid_package_name(pkg),
        _ => false,
    }
}

/// Whether a path is outside what the file browser may delete, rename or
/// create in: only items below `/sdcard` (and its real places under
/// `/storage` and `/data/media`), `/data/local/tmp` and an app's data folder
/// (`/data/data/<package>`, `/data/user/<n>/<package>`) are allowed, and
/// never the area roots themselves. Paths that are not absolute, or have `.`
/// or `..` parts, are refused; repeated and trailing slashes don't hide a
/// path. This is the lexical check; the folder is resolved on the device
/// as well (see [`Adb::fs_op`]), because a link can lead out of an area.
pub fn protected_path(p: &str) -> bool {
    plain_components(p).is_none_or(|c| !in_user_area(&c))
}

/// `/a/b` of the first parts of a path's aliases: shared storage and an app's
/// data folder have more than one name.
fn canonical_alias(p: &str) -> String {
    for (alias, real) in [
        ("/storage/self/primary", "/storage/emulated/0"),
        ("/sdcard", "/storage/emulated/0"),
        ("/data/user/0", "/data/data"),
    ] {
        if p == alias {
            return real.to_owned();
        }
        if let Some(rest) = p.strip_prefix(alias).filter(|r| r.starts_with('/')) {
            return format!("{real}{rest}");
        }
    }
    // `/data/media/<n>` is what `/storage/emulated/<n>` shows (a FUSE view,
    // not a link, so the device's `pwd -P` doesn't join them either).
    if let Some(rest) = p.strip_prefix("/data/media/") {
        let user = rest.split('/').next().unwrap_or("");
        if !user.is_empty() && user.bytes().all(|b| b.is_ascii_digit()) {
            return format!("/storage/emulated/{rest}");
        }
    }
    p.to_owned()
}

/// Whether two device paths name the same place once the usual aliases of
/// shared storage (`/sdcard`, `/storage/self/primary`) and of an app's data
/// folder (`/data/user/0`) are taken as equal.
pub fn same_place(a: &str, b: &str) -> bool {
    canonical_alias(a) == canonical_alias(b)
}

/// Whether `n` can be the name of one file or folder: 1 to 255 bytes, not `.`
/// or `..`, no `/`, no control character (NUL, CR, LF and the rest) and no
/// invisible character (bidi controls, zero-width characters and the rest of
/// [`crate::is_invisible_format`]).
pub fn valid_entry_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 255
        && n != "."
        && n != ".."
        && !n.contains('/')
        && !n
            .chars()
            .any(|c| c.is_control() || crate::plain::is_invisible_format(c))
}

/// Whether `n` is safe as the name of something that already exists on the
/// device: the same rules as [`valid_entry_name`] except the invisible
/// characters (a Persian or emoji name holds U+200C or U+200D, and such a file
/// must stay deletable and renamable).
fn safe_existing_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 255
        && n != "."
        && n != ".."
        && !n.contains('/')
        && !n.contains(char::is_control)
}

/// `path` as the plain form the device is given (no empty parts), after the
/// checks every file change needs: a valid remote path that is not protected.
fn checked_target(path: &str) -> Result<String, AdbError> {
    validate_remote_path(path)?;
    if protected_path(path) {
        return Err(AdbError::ProtectedPath);
    }
    // `protected_path` accepted it, so the components are plain.
    let parts = plain_components(path).ok_or(AdbError::ProtectedPath)?;
    Ok(format!("/{}", parts.join("/")))
}

/// A destination folder as its plain form: a valid remote path without `.`
/// or `..` parts (the places pasted into are checked by [`checked_target`]).
fn checked_folder(path: &str) -> Result<String, AdbError> {
    validate_remote_path(path)?;
    let parts = plain_components(path).ok_or(AdbError::ProtectedPath)?;
    Ok(format!("/{}", parts.join("/")))
}

/// Whether the plain path `inner` is `outer` or below it, with the aliases
/// of [`same_place`] taken as equal.
fn within(inner: &str, outer: &str) -> bool {
    let inner = canonical_alias(inner);
    let outer = canonical_alias(outer);
    inner == outer || inner.starts_with(&format!("{}/", outer.trim_end_matches('/')))
}

/// The checks of a paste before anything is sent: at most [`MAX_ITEMS`]
/// items, each a plain path in a user area with a safe name (no control
/// character), its place in `dest` in a user area too, `dest` not the
/// item's own folder, not the item or below it, and that place not a folder
/// the item is in. Returns the plain `dest` and each item's folder and name.
fn checked_paste(
    items: &[String],
    dest: &str,
) -> Result<(String, Vec<(String, String)>), AdbError> {
    if items.len() > MAX_ITEMS {
        return Err(AdbError::InvalidArgument);
    }
    let dest = checked_folder(dest)?;
    let mut checked = Vec::with_capacity(items.len());
    let mut names = std::collections::HashMap::new();
    for item in items {
        let item = checked_target(item)?;
        let (dir, name) = split_path(&item);
        if !safe_existing_name(name) {
            return Err(AdbError::InvalidName);
        }
        // A second item of the same name would replace the first in `dest`.
        // Shared storage ignores case, so names are compared in lowercase on
        // every path (a rare valid pair elsewhere is refused, never lost).
        if let Some(first) = names.insert(name.to_lowercase(), item.clone()) {
            return Err(AdbError::DeviceRefused {
                reason: format!(
                    "two of the items have the same name: {} and {}; paste them one at a time",
                    crate::sanitize_line(&first, false),
                    crate::sanitize_line(&item, false)
                ),
            });
        }
        let target = checked_target(&format!("{}/{name}", dest.trim_end_matches('/')))?;
        if same_place(dir, &dest) {
            return Err(AdbError::DeviceRefused {
                reason: "the item is already in this folder: Paste into another folder".to_owned(),
            });
        }
        if within(&dest, &item) || within(dir, &target) {
            return Err(AdbError::DeviceRefused {
                reason: "an item can't be pasted into itself or over a folder it is in".to_owned(),
            });
        }
        checked.push((dir.to_owned(), name.to_owned()));
    }
    Ok((dest, checked))
}

/// The error of a device-side file script (`FS_SCRIPT`, `PASTE_SCRIPT`,
/// `PASTE_CONFLICTS_SCRIPT`) that exited non-zero, by its exit code (73:
/// root would have changed shared storage; 125:
/// the shell user's guard refused, so the script never ran); any other
/// failure gives the first line of its output, or `fallback`.
fn script_refusal(exec: &Exec, fallback: &str) -> AdbError {
    let refused = |reason: &str| AdbError::DeviceRefused {
        reason: reason.to_owned(),
    };
    match exec.code {
        Some(64) => AdbError::InvalidName,
        Some(66) => refused("the folder couldn't be opened on the device"),
        Some(67) => AdbError::ProtectedPath,
        Some(68) => refused("an item with that name already exists"),
        Some(69) => refused("an item can't be pasted into itself or into the folder it came from"),
        Some(73) => AdbError::SharedStorageAsRoot,
        // The shell user's guard (see `SHELL_USER_GUARD`): the command
        // never ran.
        Some(125) => {
            refused("the device couldn't switch to the shell user, so nothing was changed")
        }
        _ => {
            let reason = match first_nonempty_line(&exec.stderr) {
                r if r.is_empty() => first_nonempty_line(&exec.stdout),
                r => r,
            };
            refused(if reason.is_empty() { fallback } else { &reason })
        }
    }
}

/// The folder and the last part of a plain path from [`checked_target`].
fn split_path(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((dir, name)) => (dir, name),
        None => ("/", path),
    }
}

/// The shell user's uid.
pub const SHELL_UID: &str = "2000";
/// Runs as `sh -c` under `su 2000` before every command of the shell user
/// reached from a root adbd (Research devices; see [`shell_user_prefix`]):
/// exits 125 (the command never runs) unless the uid is the shell user's,
/// else runs the command in its place.
pub const SHELL_USER_GUARD: &str = r#"[ "$(id -u)" = 2000 ] || exit 125; exec "$@""#;
/// `$0` of [`SHELL_USER_GUARD`].
pub const SHELL_USER_GUARD_NAME: &str = "aemu-shell-user";

/// The words that run a command as the shell user from a root adbd:
/// `su 2000 sh -c <guard> aemu-shell-user`. A failed drop runs nothing.
pub fn shell_user_prefix() -> Vec<String> {
    [
        "su",
        SHELL_UID,
        "sh",
        "-c",
        SHELL_USER_GUARD,
        SHELL_USER_GUARD_NAME,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The words to put before a device command: nothing, `run-as <package>`
/// with a valid package name, or exactly [`shell_user_prefix`]. Anything
/// else is refused.
fn checked_prefix(prefix: &[String]) -> Result<Vec<&str>, AdbError> {
    match prefix {
        [] => Ok(Vec::new()),
        [run_as, package] if run_as == "run-as" && valid_package_name(package) => {
            Ok(vec!["run-as", package.as_str()])
        }
        words if words == shell_user_prefix().as_slice() => {
            Ok(words.iter().map(String::as_str).collect())
        }
        _ => Err(AdbError::InvalidPackage),
    }
}

/// The path a device printed for `readlink -f` or `pwd`: one absolute line
/// without `.` or `..` parts, or `None`.
fn plain_answer(out: &str) -> Option<String> {
    // Only the line end goes: a trailing space is part of the name.
    let line = out.strip_suffix('\n').unwrap_or(out);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() || validate_remote_path(line).is_err() {
        return None;
    }
    let parts = plain_components(line)?;
    Some(format!("/{}", parts.join("/")))
}

/// The `case` patterns of the places below a user area's root, as the
/// device-side scripts check a resolved path (mirroring [`protected_path`];
/// no area root matches). Exported for the core's Upload scripts.
#[macro_export]
macro_rules! user_areas {
    () => {
        "/storage/emulated/[0-9]*/?*|/storage/self/primary/?*|/data/media/[0-9]*/?*|/data/local/tmp/?*|/data/data/?*/?*|/data/user/[0-9]*/?*/?*|/data/user_de/[0-9]*/?*/?*"
    };
}

/// The device-side guard that keeps root out of shared storage (fix round
/// 1, I-1): the shell function `aemu_rs <resolved path>` succeeds when the
/// path is in shared storage (`/storage`, `/sdcard`, `/data/media`, `/mnt`)
/// and the script runs as root (uid 0), or its user can't be told (`id`
/// fails or prints no number: fails closed). Exempt, and so root's, is only
/// what lies below `Android/data/` or `Android/obb/` (any case) right at a
/// volume's root: `/storage/emulated/<n>/`, `/storage/self/primary/`,
/// `/sdcard/`, `/data/media/<n>/` or `/storage/<volume id>/`
/// (bind-mounted app folders on ext4); never those folders themselves, nor
/// an `Android/data` deeper down (fix round 2). The file scripts call it on
/// every resolved path they change, so
/// a link from app data or `/data/local/tmp` into shared storage, or a
/// `/data/media/<n>` path, is refused with exit 73
/// ([`AdbError::SharedStorageAsRoot`]): shared storage is changed only as
/// the shell user. Exported for the core's own root write scripts (the
/// save's `ROOT_WRITE_SCRIPT`, Upload's name claim).
#[macro_export]
macro_rules! root_shared_fn {
    () => {
        r#"aemu_rs() { case "$1" in /storage/*|/sdcard|/sdcard/*|/data/media/*|/mnt/*) ;; *) return 1;; esac; u=$(id -u) || return 0; case "$u" in 0) ;; ""|*[!0-9]*) return 0;; *) return 1;; esac; case "$1" in /storage/emulated/*) k=n; r=${1#/storage/emulated/};; /storage/self/primary/*) k=n; r=0/${1#/storage/self/primary/};; /sdcard/*) k=n; r=0/${1#/sdcard/};; /data/media/*) k=n; r=${1#/data/media/};; /storage/*) k=v; r=${1#/storage/};; *) return 0;; esac; case "$r" in */*) ;; *) return 0;; esac; v=${r%%/*}; case "$k$v" in n|v|n*[!0-9]*|v*[!0-9A-Fa-f-]*) return 0;; esac; l=$(printf '%s' "${r#*/}" | tr 'A-Z' 'a-z') || return 0; case "$l" in android/data/?*|android/obb/?*) return 1;; esac; return 0; }
"#
    };
}

/// The device-side script of a change. It runs as ONE `sh -c` with the
/// parent folder, the item's name, the operation and (rename) the new name as
/// separate arguments (`$1`..`$4`): it enters the folder with `cd -P`, takes
/// the real folder from `pwd -P`, checks that `<real folder>/<name>` is
/// below the root of a user area (mirroring [`protected_path`]; no area root
/// matches) and then acts only on `./<name>`, so a link or a swapped folder
/// can't redirect it after the check. Exit codes: 64 bad name, 66 folder
/// can't be entered, 67 outside user storage, 68 the target exists (rename,
/// new file), 73 root would change shared storage (see [`root_shared_fn`]).
const FS_SCRIPT: &str = concat!(
    root_shared_fn!(),
    r#"case "$2" in ""|*/*|.|..) exit 64;; esac
case "$3" in rename) case "$4" in ""|*/*|.|..) exit 64;; esac;; esac
cd -P -- "$1" 2>/dev/null || exit 66
d=$(pwd -P) || exit 66
case "$d/$2" in
  "#,
    user_areas!(),
    r#") ;;
  *) exit 67;;
esac
aemu_rs "$d/$2" && exit 73
case "$3" in rename) aemu_rs "$d/$4" && exit 73;; esac
case "$3" in
  delete) rm -rf -- "./$2";;
  mkdir) mkdir -- "./$2";;
  rename) if [ -e "./$4" ] || [ -L "./$4" ]; then exit 68; fi; mv -n -- "./$2" "./$4";;
  newfile) if [ -e "./$2" ] || [ -L "./$2" ]; then exit 68; fi; : > "./$2";;
  *) exit 64;;
esac"#
);

/// The device-side script of one pasted item (decision 8). It runs as ONE
/// `sh -c` with the item's folder (`$1`), its name (`$2`), the destination
/// folder (`$3`), `copy` or `move` (`$4`) and `0` or `1` for replace (`$5`)
/// as separate arguments. `$5` is `1` only for an item whose name the user
/// confirmed for replacement (see [`FsOp::Paste`]); every other item that
/// finds its name taken stops with 68 and removes nothing. Both folders are entered with `cd -P` and taken
/// from `pwd -P`; the item's place in each must be below a user area's root.
/// It refuses the item's own folder as the destination, a destination that
/// is the item or below it, and replacing a folder the item is in, both by
/// path (with `/data/media/<n>` read as `/storage/emulated/<n>`, a FUSE view
/// that `pwd -P` doesn't join) and by file identity (`-ef`, before the
/// `rm`: a source reached by another name is never removed); then it
/// works in the destination on `./<name>`. The item's folder is held open
/// as fd 4 right after its check, and `mv`/`cp` reach the item only
/// through `/proc/$$/fd/4/<name>` (the shell's own descriptor: Android's
/// mksh doesn't pass fds above 2 opened by `exec` on to commands), so a
/// folder on its path swapped for a link after the check (final review
/// M-1) changes nothing: the folder that was checked is the one used.
/// The descriptor's folder is checked with `ls -d` before anything is
/// removed (66 when it can't be reached; a missing item is still 72). A replace removes the existing item
/// first (`rm -rf`), then `cp -a` or `mv` runs. Exit codes: 64 bad argument, 66 a folder can't
/// be entered, 67 outside user storage, 68 the name exists (no replace), 69
/// into itself or its own folder, 72 `rm`, `cp` or `mv` failed, 73 root
/// would read or change shared storage on either side (see
/// [`root_shared_fn`]; a Move would remove the source as root).
pub const PASTE_SCRIPT: &str = concat!(
    root_shared_fn!(),
    r#"case "$2" in ""|*/*|.|..) exit 64;; esac
case "$4" in copy|move) ;; *) exit 64;; esac
case "$5" in 0|1) ;; *) exit 64;; esac
area() { case "$1" in "#,
    user_areas!(),
    r#") return 0;; esac; return 1; }
cd -P -- "$1" 2>/dev/null || exit 66
s=$(pwd -P) || exit 66
area "$s/$2" || exit 67
aemu_rs "$s/$2" && exit 73
exec 4< . || exit 66
p=/proc/$$/fd/4
cd -P -- "$3" 2>/dev/null || exit 66
t=$(pwd -P) || exit 66
area "$t/$2" || exit 67
aemu_rs "$t/$2" && exit 73
view() { case "$1" in /data/media/[0-9]*) echo "/storage/emulated/${1#/data/media/}";; *) echo "$1";; esac; }
under() { d=$1; while :; do [ "$d" -ef "$2" ] && return 0; case "$d" in /*/*) d=${d%/*};; *) return 1;; esac; done; }
sv=$(view "$s"); tv=$(view "$t")
if [ "$sv" = "$tv" ] || [ "$s" -ef "$t" ]; then exit 69; fi
case "$tv/" in "$sv/$2/"*) exit 69;; esac
case "$sv/" in "$tv/$2/"*) exit 69;; esac
if [ ! -L "$s/$2" ] && under "$t" "$s/$2"; then exit 69; fi
ls -d -- "$p/" >/dev/null 2>&1 || exit 66
if [ -e "./$2" ] || [ -L "./$2" ]; then
  [ "$5" = 1 ] || exit 68
  if [ ! -L "./$2" ] && { [ "$s/$2" -ef "./$2" ] || under "$s" "./$2"; }; then exit 69; fi
  rm -rf -- "./$2" || exit 72
fi
if [ "$4" = move ]; then
  mv -- "$p/$2" "./$2" || exit 72
else
  cp -a -- "$p/$2" "./$2" || exit 72
fi"#
);

/// The device-side script of [`Adb::paste_conflicts`]: `$1` the destination
/// folder, then the names. It enters the folder with `cd -P` and prints each
/// name that exists there (a dangling link too), NUL-ended. Exit codes: 64
/// bad name, 66 the folder can't be entered, 67 outside user storage, 73
/// root would paste into shared storage (see [`root_shared_fn`]).
pub const PASTE_CONFLICTS_SCRIPT: &str = concat!(
    root_shared_fn!(),
    r#"cd -P -- "$1" 2>/dev/null || exit 66
t=$(pwd -P) || exit 66
shift
for n in "$@"; do
  case "$n" in ""|*/*|.|..) exit 64;; esac
  case "$t/$n" in "#,
    user_areas!(),
    r#") ;; *) exit 67;; esac
  aemu_rs "$t/$n" && exit 73
  if [ -e "./$n" ] || [ -L "./$n" ]; then printf '%s\000' "$n"; fi
done"#
);

/// Whether `ls` complained about an option it doesn't have (`-Z`).
fn ls_option_unknown(exec: &Exec) -> bool {
    let text = format!("{}\n{}", exec.stderr, exec.stdout).to_lowercase();
    ["unknown option", "invalid option", "unrecognized option"]
        .iter()
        .any(|m| text.contains(m))
}

/// Whether a failed `kill` says that the process does not exist (any other
/// failure of it is a real error).
fn process_gone(e: &AdbError) -> bool {
    matches!(e, AdbError::Failed { stderr, .. } if stderr.contains("No such process"))
}

/// The longest global setting value read back.
pub const MAX_SETTING_VALUE: usize = 256;

/// A global setting's name: 1 to 64 of `a-z` and `_`.
fn validate_setting_key(key: &str) -> Result<(), AdbError> {
    let ok =
        (1..=64).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(AdbError::InvalidSetting)
    }
}

/// A global setting value we write: 1 to 64 of `0-9 A-Z a-z . : -`.
fn validate_setting_value(value: &str) -> Result<(), AdbError> {
    let ok = (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(AdbError::InvalidSetting)
    }
}

fn validate_package(pkg: &str) -> Result<(), AdbError> {
    if valid_package_name(pkg) {
        Ok(())
    } else {
        Err(AdbError::InvalidPackage)
    }
}

/// A local path as one argv entry that adb cannot read as an option.
fn local_arg(p: &Path) -> OsString {
    if p.as_os_str().to_string_lossy().starts_with('-') {
        let mut s = OsString::from("./");
        s.push(p.as_os_str());
        s
    } else {
        p.as_os_str().to_owned()
    }
}

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// The last line that is not blank or a stack frame: the exception message
/// (`java.lang.SecurityException: ... not a changeable permission type`).
fn last_message_line(s: &str) -> String {
    let line = s
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && !l.starts_with("at "));
    trim_to(line.unwrap_or(""), MAX_REASON)
}

/// The first non-empty line of device output, as plain text (see
/// [`crate::sanitize_line`]) and at most [`MAX_REASON`] bytes.
fn first_nonempty_line(s: &str) -> String {
    let line = s.lines().map(str::trim).find(|l| !l.is_empty());
    trim_to(&crate::sanitize_line(line.unwrap_or(""), false), MAX_REASON)
}

/// Whether a search may not start in `dir`: the root, `/proc`, `/sys`, `/dev`
/// (and below), or a path with `.` or `..` parts.
fn system_tree(dir: &str) -> bool {
    plain_components(dir)
        .is_none_or(|c| matches!(c.first(), None | Some(&("proc" | "sys" | "dev"))))
}

impl Adb {
    /// `shell_exec` with the words of `prefix` (`run-as <package>`) before `args`.
    async fn shell_with(
        &self,
        serial: &str,
        prefix: &[&str],
        args: &[&str],
    ) -> Result<Exec, AdbError> {
        let all: Vec<&str> = prefix.iter().chain(args).copied().collect();
        self.shell_exec(serial, &all).await
    }

    /// Whether this device's `ls` is known to lack `-Z`.
    fn no_context(&self, serial: &str) -> bool {
        self.no_context
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(serial)
    }

    fn remember_no_context(&self, serial: &str) {
        self.no_context
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(serial.to_owned());
    }

    /// Like `shell` but returns the whole result (a non-zero exit is not an error here).
    async fn shell_exec(&self, serial: &str, args: &[&str]) -> Result<Exec, AdbError> {
        validate_serial(serial)?;
        let argv = device_argv(serial, "shell", args);
        self.exec(&argv, self.timeout).await
    }

    /// `settings get global <key>`: `None` when the device has no value
    /// (`null`). The value is device output: one line, made plain, at most
    /// [`MAX_SETTING_VALUE`] characters.
    pub async fn get_global_setting(
        &self,
        serial: &str,
        key: &str,
    ) -> Result<Option<String>, AdbError> {
        validate_setting_key(key)?;
        let out = self
            .shell(serial, &["settings", "get", "global", key])
            .await?;
        let line = out.lines().next().unwrap_or("").trim();
        if line.is_empty() || line == "null" {
            return Ok(None);
        }
        let plain = crate::sanitize_line(line, false);
        Ok(Some(plain.chars().take(MAX_SETTING_VALUE).collect()))
    }

    /// `settings put global <key> <value>`.
    pub async fn put_global_setting(
        &self,
        serial: &str,
        key: &str,
        value: &str,
    ) -> Result<(), AdbError> {
        validate_setting_key(key)?;
        validate_setting_value(value)?;
        self.shell(serial, &["settings", "put", "global", key, value])
            .await?;
        Ok(())
    }

    /// `settings delete global <key>` (no error when there was none).
    pub async fn delete_global_setting(&self, serial: &str, key: &str) -> Result<(), AdbError> {
        validate_setting_key(key)?;
        self.shell(serial, &["settings", "delete", "global", key])
            .await?;
        Ok(())
    }

    /// `adb install -r -t <apk>`; `Ok` only when adb prints a `Success` line.
    pub async fn install_apk(&self, serial: &str, apk: &Path) -> Result<(), AdbError> {
        validate_serial(serial)?;
        let mut argv = os(&["-s", serial, "install", "-r", "-t"]);
        argv.push(local_arg(apk));
        let exec = self.exec(&argv, INSTALL_TIMEOUT).await?;
        if exec.stdout.lines().any(|l| l.trim() == "Success") {
            return Ok(());
        }
        let text = format!("{}\n{}", exec.stdout, exec.stderr);
        Err(AdbError::DeviceRefused {
            reason: install_failure_reason(&text),
        })
    }

    /// Installs a patched build (M7 D19.8) as a new install: one file with
    /// `adb install -t <apk>`, a base and its splits (base first) with
    /// `adb install-multiple -t <apk>…`. Never `-r` (replace) or `-d`
    /// (downgrade): the caller uninstalls the old app first. `-t` as
    /// Apps → Install APK has it. `Ok` only when adb prints `Success`.
    pub async fn install_multiple(
        &self,
        serial: &str,
        apks: &[std::path::PathBuf],
    ) -> Result<(), AdbError> {
        validate_serial(serial)?;
        if apks.is_empty() {
            return Err(AdbError::DeviceRefused {
                reason: "no APK to install".into(),
            });
        }
        let verb = if apks.len() == 1 {
            "install"
        } else {
            "install-multiple"
        };
        let mut argv = os(&["-s", serial, verb, "-t"]);
        argv.extend(apks.iter().map(|p| local_arg(p)));
        let exec = self.exec(&argv, INSTALL_TIMEOUT).await?;
        if exec.stdout.lines().any(|l| l.trim() == "Success") {
            return Ok(());
        }
        let text = format!("{}\n{}", exec.stdout, exec.stderr);
        Err(AdbError::DeviceRefused {
            reason: install_failure_reason(&text),
        })
    }

    /// `pm uninstall <pkg>` (the app and its data for every user); `Ok`
    /// only when the device answers `Success`.
    pub async fn uninstall(&self, serial: &str, pkg: &str) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        let exec = self.shell_exec(serial, &["pm", "uninstall", pkg]).await?;
        if exec.stdout.lines().any(|l| l.trim() == "Success") {
            return Ok(());
        }
        Err(AdbError::DeviceRefused {
            reason: first_nonempty_line(&format!("{}\n{}", exec.stdout, exec.stderr)),
        })
    }

    /// `/proc/net/tcp` and `/proc/net/tcp6` in one device script, each after
    /// its section marker (read with [`crate::parse_guest_sockets`]); call it
    /// as root. At most [`crate::NET_CAP`] bytes: a longer output is cut
    /// at its last whole line. Output without the first marker is the
    /// device's error text.
    pub async fn proc_net_tcp(&self, serial: &str) -> Result<String, AdbError> {
        let out = self
            .exec_out_bytes(
                serial,
                &["sh", "-c", crate::nettable::NET_SCRIPT],
                crate::NET_CAP,
                DUMP_TIMEOUT,
            )
            .await?;
        let mut bytes = out.bytes;
        if out.truncated {
            // The last line may be cut anywhere (in a uid, say).
            let whole = bytes.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
            bytes.truncate(whole);
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let marked = text
            .lines()
            .next()
            .is_some_and(|l| l.trim() == crate::nettable::TCP4_MARK);
        if !marked {
            return Err(AdbError::DeviceRefused {
                reason: first_nonempty_line(&text),
            });
        }
        Ok(text)
    }

    /// The packages with their uids, from `pm list packages -U`.
    pub async fn packages_with_uid(&self, serial: &str) -> Result<Vec<(String, u32)>, AdbError> {
        let out = self
            .shell(serial, &["pm", "list", "packages", "-U"])
            .await?;
        Ok(crate::parse_packages_with_uid(&out))
    }

    /// Every installed app with its version code and uid, from
    /// `pm list packages -U --show-versioncode`, once with `-3` (the user's
    /// apps) and once with `-s` (system apps): a read only, nothing on the
    /// device changes. Sorted by package, at most [`MAX_APP_ROWS`]; the flag
    /// says rows were left out past it.
    pub async fn packages_with_versions(
        &self,
        serial: &str,
    ) -> Result<(Vec<AppVersionRow>, bool), AdbError> {
        let mut rows = Vec::new();
        for (flag, system) in [("-3", false), ("-s", true)] {
            let out = self
                .shell(
                    serial,
                    &["pm", "list", "packages", "-U", "--show-versioncode", flag],
                )
                .await?;
            rows.extend(parse_packages_with_versions(&out, system));
        }
        rows.sort_by(|a, b| a.package.cmp(&b.package).then(a.system.cmp(&b.system)));
        rows.dedup_by(|a, b| a.package == b.package);
        let more = rows.len() > MAX_APP_ROWS;
        rows.truncate(MAX_APP_ROWS);
        Ok((rows, more))
    }

    /// Installed packages (third-party only unless `include_system`).
    pub async fn list_packages(
        &self,
        serial: &str,
        include_system: bool,
    ) -> Result<Vec<PackageInfo>, AdbError> {
        let mut args = vec!["pm", "list", "packages", "-f"];
        if !include_system {
            args.push("-3");
        }
        let mut v = parse_package_list(&self.shell(serial, &args).await?);
        v.truncate(MAX_ITEMS);
        Ok(v)
    }

    /// Start the package's launcher activity.
    pub async fn launch_app(&self, serial: &str, pkg: &str) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        let args = [
            "monkey",
            "-p",
            pkg,
            "-c",
            "android.intent.category.LAUNCHER",
            "1",
        ];
        let exec = self.shell_exec(serial, &args).await?;
        if exec.stdout.contains("No activities found")
            || exec.stderr.contains("No activities found")
        {
            return Err(AdbError::DeviceRefused {
                reason: "no launcher activity".to_owned(),
            });
        }
        if exec.success {
            Ok(())
        } else {
            Err(exec.into_failed())
        }
    }

    /// `am force-stop <pkg>`.
    pub async fn force_stop(&self, serial: &str, pkg: &str) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        self.shell(serial, &["am", "force-stop", pkg]).await?;
        Ok(())
    }

    /// `am force-stop --user <user> <pkg>`: stops the app for that user only.
    pub async fn force_stop_user(
        &self,
        serial: &str,
        pkg: &str,
        user: u32,
    ) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        let user = user.to_string();
        self.shell(serial, &["am", "force-stop", "--user", &user, pkg])
            .await?;
        Ok(())
    }

    /// The APK paths of a package (`pm path`).
    pub async fn apk_paths(&self, serial: &str, pkg: &str) -> Result<Vec<String>, AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        Ok(parse_apk_paths(
            &self.shell(serial, &["pm", "path", pkg]).await?,
        ))
    }

    /// `dumpsys package <pkg>`, at most [`MAX_DUMP_BYTES`] of it (lossy text).
    pub async fn app_dump(&self, serial: &str, pkg: &str) -> Result<CappedText, AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        let out = self
            .exec_out_bytes(
                serial,
                &["dumpsys", "package", pkg],
                crate::MAX_DUMP_BYTES,
                DUMP_TIMEOUT,
            )
            .await?;
        Ok(out.into())
    }

    /// `pm grant|revoke <pkg> <permission>`. The device refuses permissions
    /// that are not runtime permissions of the app, or are fixed by policy;
    /// its answer is the [`AdbError::DeviceRefused`] reason.
    pub async fn set_permission(
        &self,
        serial: &str,
        pkg: &str,
        permission: &str,
        grant: bool,
    ) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        if !valid_permission(permission) {
            return Err(AdbError::InvalidPermission);
        }
        let verb = if grant { "grant" } else { "revoke" };
        self.refuse_on_failure(
            self.shell_exec(serial, &["pm", verb, pkg, permission])
                .await?,
        )
    }

    /// `cmd appops set <pkg> <op> <mode>`.
    pub async fn set_app_op(
        &self,
        serial: &str,
        pkg: &str,
        op: &str,
        mode: AppOpMode,
    ) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        if !valid_app_op(op) {
            return Err(AdbError::InvalidAppOp);
        }
        let args = ["cmd", "appops", "set", pkg, op, mode.as_arg()];
        self.refuse_on_failure(self.shell_exec(serial, &args).await?)
    }

    /// `cmd appops get <pkg>`, at most 256 KiB of it (lossy text).
    pub async fn app_ops(&self, serial: &str, pkg: &str) -> Result<CappedText, AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        let out = self
            .exec_out_bytes(
                serial,
                &["cmd", "appops", "get", pkg],
                MAX_APP_OPS_BYTES,
                DUMP_TIMEOUT,
            )
            .await?;
        Ok(out.into())
    }

    /// A failed run, or one that printed an exception (older `pm` exits 0
    /// after printing it), is the device refusing: its first line is the reason.
    fn refuse_on_failure(&self, exec: Exec) -> Result<(), AdbError> {
        let text = format!("{}\n{}", exec.stderr, exec.stdout);
        if exec.success && !text.contains("Exception") && !text.contains("Error:") {
            return Ok(());
        }
        Err(AdbError::DeviceRefused {
            reason: crate::sanitize_line(&last_message_line(&text), false),
        })
    }

    /// Whether `run-as <pkg>` works, which only a debuggable app allows: the
    /// device's own answer, unlike the flag text of `dumpsys package` (which
    /// an app can forge). `false` only when `run-as` itself refuses (it says
    /// so on stderr as `run-as: ...`); any other failure, such as adb being
    /// offline, is an error: no answer.
    pub async fn is_debuggable(&self, serial: &str, pkg: &str) -> Result<bool, AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        let exec = self.shell_exec(serial, &["run-as", pkg, "true"]).await?;
        if exec.success {
            Ok(true)
        } else if exec.stderr.contains("run-as:") {
            Ok(false)
        } else {
            Err(exec.into_failed())
        }
    }

    /// `adb push <local> <remote>`: `remote` is a folder to copy into or the
    /// full path the copy gets (Upload picks a free one first).
    pub async fn push(&self, serial: &str, local: &Path, remote: &str) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_remote_path(remote)?;
        let mut argv = os(&["-s", serial, "push"]);
        argv.push(local_arg(local));
        argv.push(remote.into());
        self.exec(&argv, TRANSFER_TIMEOUT).await?.into_stdout()?;
        Ok(())
    }

    /// Pushes `bytes` as the file `name` into `remote_dir`: the bytes are
    /// written under their final name (owner-only) into a new private temp
    /// folder, that file is `adb push`ed, and the folder is removed again,
    /// also on failure. `name` must pass [`valid_entry_name`]. Meant for
    /// small files (a certificate); the write is synchronous.
    pub async fn push_bytes(
        &self,
        serial: &str,
        name: &str,
        bytes: &[u8],
        remote_dir: &str,
    ) -> Result<(), AdbError> {
        if !valid_entry_name(name) {
            return Err(AdbError::InvalidName);
        }
        validate_serial(serial)?;
        validate_remote_path(remote_dir)?;
        // Owner-only (0700 on Unix), removed on drop.
        let mut builder = tempfile::Builder::new();
        builder.prefix("aemu-push-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let folder = builder.tempdir()?;
        let local = folder.path().join(name);
        {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&local)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        let result = self.push(serial, &local, remote_dir).await;
        let removed = folder.close();
        result?;
        removed?;
        Ok(())
    }

    /// List a directory (`ls -la`). A partly unreadable directory still
    /// returns what could be read.
    pub async fn list_dir(
        &self,
        serial: &str,
        prefix: &[String],
        path: &str,
    ) -> Result<DirListing, AdbError> {
        validate_serial(serial)?;
        validate_remote_path(path)?;
        let prefix = checked_prefix(prefix)?;
        let mut dir = path.to_owned();
        if !dir.ends_with('/') {
            dir.push('/');
        }
        // `-Z` adds the SELinux label; an `ls` without it is remembered for
        // this device so the next listing doesn't try it again.
        let with_context = !self.no_context(serial);
        let flags = if with_context { "-labZ" } else { "-lab" };
        let mut exec = self
            .shell_with(serial, &prefix, &["ls", flags, &dir])
            .await?;
        // Without `-Z`, or when its rows can't be read (another column
        // order), the plain listing is the fallback; it is remembered.
        if with_context
            && ((!exec.success && ls_option_unknown(&exec)) || dropped_ls_rows(&exec.stdout) > 0)
        {
            self.remember_no_context(serial);
            exec = self
                .shell_with(serial, &prefix, &["ls", "-lab", &dir])
                .await?;
        }
        let hidden = dropped_ls_rows(&exec.stdout);
        let mut entries = parse_ls_la(&exec.stdout);
        if !exec.success && entries.is_empty() {
            let reason = first_nonempty_line(&exec.stderr);
            return Err(AdbError::DeviceRefused {
                reason: if reason.is_empty() {
                    "could not list the folder".to_owned()
                } else {
                    reason
                },
            });
        }
        let truncated = entries.len() > MAX_ITEMS;
        entries.truncate(MAX_ITEMS);
        Ok(DirListing {
            entries,
            truncated,
            hidden,
        })
    }

    /// Files under `dir` changed in the last `minutes` (1 to 10 080): `find
    /// <dir> -type f -mmin -<minutes> -exec ls -labZ {} +`, newest first,
    /// capped at [`MAX_ITEMS`]. A partly unreadable tree still returns what
    /// could be read. `/`, `/proc`, `/sys` and `/dev` are refused
    /// ([`AdbError::ProtectedPath`]), as by the secrets search.
    pub async fn find_recent(
        &self,
        serial: &str,
        prefix: &[String],
        dir: &str,
        minutes: u32,
    ) -> Result<RecentListing, AdbError> {
        validate_serial(serial)?;
        validate_remote_path(dir)?;
        if !(1..=MAX_RECENT_MINUTES).contains(&minutes) {
            return Err(AdbError::InvalidArgument);
        }
        if system_tree(dir) {
            return Err(AdbError::ProtectedPath);
        }
        let prefix = checked_prefix(prefix)?;
        let age = format!("-{minutes}");
        let with_context = !self.no_context(serial);
        let run = |flags: &'static str| {
            let (prefix, age) = (&prefix, &age);
            async move {
                self.shell_with(
                    serial,
                    prefix,
                    &[
                        "find", dir, "-type", "f", "-mmin", age, "-exec", "ls", flags, "{}", "+",
                    ],
                )
                .await
            }
        };
        let mut exec = run(if with_context { "-labZ" } else { "-lab" }).await?;
        // The same fallback as `list_dir`: an `ls` without `-Z`, or rows
        // that can't be read with it, are tried again without.
        if with_context
            && ((!exec.success && ls_option_unknown(&exec)) || dropped_ls_rows(&exec.stdout) > 0)
        {
            self.remember_no_context(serial);
            exec = run("-lab").await?;
        }
        let hidden = dropped_ls_rows(&exec.stdout);
        let mut entries = parse_recent_ls(&exec.stdout);
        if !exec.success && entries.is_empty() {
            let reason = first_nonempty_line(&exec.stderr);
            // `find` exits non-zero when part of the tree can't be read; with
            // nothing found and no message there is nothing to report.
            if !reason.is_empty() {
                return Err(AdbError::DeviceRefused { reason });
            }
        }
        // Output that hit the capture limit ends in a note: more files exist.
        let truncated = entries.len() > MAX_ITEMS || exec.stdout.ends_with("[output truncated]");
        entries.truncate(MAX_ITEMS);
        Ok(RecentListing {
            entries,
            truncated,
            hidden,
        })
    }

    /// Searches the regular files under `dir` with the device's `grep`, in one
    /// device script ([`GREP_SCRIPT`]), keeping at most [`GREP_CAP`] bytes of
    /// its output and stopping after [`GREP_TIMEOUT`] (the device side stops
    /// itself after 55 s with `timeout` where it has one).
    ///
    /// The output is NUL-framed: first `NUL <resolved folder> NUL`, then for
    /// each file with a hit `NUL <path> NUL` and `grep -n`'s `line:text` rows
    /// (NULs removed from them, so file contents can't forge a frame). Errors
    /// go to `/dev/null`. The script ends with `marker` and a status: `find`'s
    /// exit status (124 when `timeout` stopped it),
    /// [`GREP_STATUS_NO_FOLDER`] when the folder can't be entered, or
    /// [`GREP_STATUS_REFUSED`] when it resolves to `/`, `/proc`, `/sys` or
    /// `/dev`. `marker` is 1 to 64 letters and digits, new at every call; its
    /// absence means the script didn't run to its end (for example `run-as`
    /// was refused) and what came is error text. Callers pass
    /// `secrets::grep_args()`; `prefix` is empty or `run-as <package>`.
    pub async fn grep_secrets(
        &self,
        serial: &str,
        prefix: &[String],
        dir: &str,
        grep_args: &[String],
        marker: &str,
    ) -> Result<CappedOutput, AdbError> {
        validate_serial(serial)?;
        validate_remote_path(dir)?;
        let marker_ok = !marker.is_empty()
            && marker.len() <= 64
            && marker.bytes().all(|b| b.is_ascii_alphanumeric());
        if !marker_ok {
            return Err(AdbError::InvalidArgument);
        }
        let prefix = checked_prefix(prefix)?;
        let mut args: Vec<&str> = prefix.clone();
        args.extend(["sh", "-c", GREP_SCRIPT, "sh", dir, marker]);
        args.extend(grep_args.iter().map(String::as_str));
        self.exec_out_bytes(serial, &args, GREP_CAP + marker.len() + 8, GREP_TIMEOUT)
            .await
    }

    /// Changes a device file or folder (see [`FsOp`]). The Rust side is the
    /// first gate: absolute plain paths in the user areas of
    /// [`protected_path`], an existing name that is safe
    /// (`safe_existing_name`) and a new name (a rename target, a new folder)
    /// that is also free of invisible characters ([`valid_entry_name`]). The
    /// change itself is one
    /// device-side script (see `FS_SCRIPT`) that resolves the folder and
    /// checks the user areas again before it acts on `./<name>`. Every path
    /// and name is one argv entry, never part of a command line. `prefix` is
    /// empty, `run-as <package>` or [`shell_user_prefix`] (shared storage on
    /// a Research device: a failed drop exits 125 and changes nothing).
    pub async fn fs_op(&self, serial: &str, prefix: &[String], op: FsOp) -> Result<(), AdbError> {
        validate_serial(serial)?;
        let prefix = checked_prefix(prefix)?;
        let (path, kind, new) = match op {
            FsOp::Delete(path) => (checked_target(&path)?, "delete", String::new()),
            FsOp::Mkdir(path) => (checked_target(&path)?, "mkdir", String::new()),
            FsOp::NewFile(path) => (checked_target(&path)?, "newfile", String::new()),
            FsOp::Paste {
                items,
                dest,
                mode,
                replace,
            } => {
                return self
                    .paste(serial, &prefix, &items, &dest, mode, &replace)
                    .await;
            }
            FsOp::Rename { from, to } => {
                let from = checked_target(&from)?;
                let to = checked_target(&to)?;
                if split_path(&from).0 != split_path(&to).0 {
                    return Err(AdbError::InvalidName);
                }
                (from, "rename", split_path(&to).1.to_owned())
            }
        };
        let (dir, name) = split_path(&path);
        // The existing name only needs to be safe; a new name (the rename
        // target, a new folder) must also be free of invisible characters.
        let names_ok = if kind == "mkdir" || kind == "newfile" {
            valid_entry_name(name)
        } else {
            safe_existing_name(name) && (kind != "rename" || valid_entry_name(&new))
        };
        if !names_ok {
            return Err(AdbError::InvalidName);
        }
        let exec = self
            .shell_with(
                serial,
                &prefix,
                &["sh", "-c", FS_SCRIPT, "sh", dir, name, kind, &new],
            )
            .await?;
        if exec.success {
            return Ok(());
        }
        Err(script_refusal(&exec, "the device refused the change"))
    }

    /// [`FsOp::Paste`]: every item checked first (nothing runs when one is
    /// refused), then one `PASTE_SCRIPT` per item, in order, stopping at the
    /// first failure.
    async fn paste(
        &self,
        serial: &str,
        prefix: &[&str],
        items: &[String],
        dest: &str,
        mode: PasteMode,
        replace: &[String],
    ) -> Result<(), AdbError> {
        self.paste_run(serial, prefix, items, dest, mode, replace)
            .await
            .map(|_| ())
            .map_err(|stop| stop.error)
    }

    /// [`FsOp::Paste`] that says how far it got: the number of items done,
    /// or a [`PasteStop`] naming the item that failed and how many were done
    /// before it (`item` is `None` when the checks refused the whole paste:
    /// nothing ran).
    pub async fn paste_items(
        &self,
        serial: &str,
        prefix: &[String],
        items: &[String],
        dest: &str,
        mode: PasteMode,
        replace: &[String],
    ) -> Result<usize, PasteStop> {
        let refused = |error| PasteStop {
            done: 0,
            item: None,
            error,
        };
        validate_serial(serial).map_err(refused)?;
        let prefix = checked_prefix(prefix).map_err(refused)?;
        self.paste_run(serial, &prefix, items, dest, mode, replace)
            .await
    }

    async fn paste_run(
        &self,
        serial: &str,
        prefix: &[&str],
        items: &[String],
        dest: &str,
        mode: PasteMode,
        replace: &[String],
    ) -> Result<usize, PasteStop> {
        let (dest, checked) = checked_paste(items, dest).map_err(|error| PasteStop {
            done: 0,
            item: None,
            error,
        })?;
        // Replace by name: only an item whose name the user confirmed may
        // remove a same-named item in `dest`. Names are compared ignoring
        // case, as `checked_paste` compares them (shared storage ignores
        // case, so the plan may have named the existing item in another).
        let confirmed: std::collections::HashSet<String> =
            replace.iter().map(|n| n.to_lowercase()).collect();
        for (done, (dir, name)) in checked.iter().enumerate() {
            let replace = if confirmed.contains(&name.to_lowercase()) {
                "1"
            } else {
                "0"
            };
            let stop = |error| PasteStop {
                done,
                item: Some(format!("{}/{name}", dir.trim_end_matches('/'))),
                error,
            };
            let exec = self
                .shell_with(
                    serial,
                    prefix,
                    &[
                        "sh",
                        "-c",
                        PASTE_SCRIPT,
                        "sh",
                        dir,
                        name,
                        &dest,
                        mode.as_arg(),
                        replace,
                    ],
                )
                .await
                .map_err(stop)?;
            if !exec.success {
                return Err(stop(script_refusal(&exec, "the copy or move failed")));
            }
        }
        Ok(checked.len())
    }

    /// The names of `items` (absolute paths, checked as [`FsOp::Paste`]
    /// checks them) that already exist in the folder `dest`, asked with one
    /// device script (`PASTE_CONFLICTS_SCRIPT`). Only names that were asked
    /// about are kept, each once, in the device's order, at most
    /// [`MAX_ITEMS`]; more than [`MAX_ITEMS`] items are refused.
    pub async fn paste_conflicts(
        &self,
        serial: &str,
        prefix: &[String],
        items: &[String],
        dest: &str,
    ) -> Result<Vec<String>, AdbError> {
        validate_serial(serial)?;
        let prefix = checked_prefix(prefix)?;
        let (dest, checked) = checked_paste(items, dest)?;
        if checked.is_empty() {
            return Ok(Vec::new());
        }
        let mut args: Vec<&str> = vec!["sh", "-c", PASTE_CONFLICTS_SCRIPT, "sh", &dest];
        args.extend(checked.iter().map(|(_, name)| name.as_str()));
        let exec = self.shell_with(serial, &prefix, &args).await?;
        if !exec.success {
            return Err(script_refusal(&exec, "the device couldn't list the folder"));
        }
        let asked: std::collections::HashSet<&str> =
            checked.iter().map(|(_, name)| name.as_str()).collect();
        let mut seen = std::collections::HashSet::new();
        let mut parts: Vec<&str> = exec.stdout.split('\0').collect();
        // The last part has no NUL after it: empty, or cut short.
        parts.pop();
        Ok(parts
            .into_iter()
            .filter(|n| asked.contains(n) && seen.insert(*n))
            .take(MAX_ITEMS)
            .map(str::to_owned)
            .collect())
    }

    /// The folder `dir` with every link followed, as the device sees it.
    async fn resolve_dir(
        &self,
        serial: &str,
        prefix: &[&str],
        dir: &str,
    ) -> Result<String, AdbError> {
        let first = self
            .shell_with(serial, prefix, &["readlink", "-f", "--", dir])
            .await?;
        if first.success
            && let Some(real) = plain_answer(&first.stdout)
        {
            return Ok(real);
        }
        // No `readlink -f` (an old toolbox): the shell's own `cd -P`.
        let second = self
            .shell_with(
                serial,
                prefix,
                &["sh", "-c", r#"cd -P -- "$1" && pwd"#, "sh", dir],
            )
            .await?;
        match second
            .success
            .then(|| plain_answer(&second.stdout))
            .flatten()
        {
            Some(real) => Ok(real),
            None => Err(AdbError::DeviceRefused {
                reason: "the folder couldn't be resolved on the device".to_owned(),
            }),
        }
    }

    /// `path` with its folder resolved, which must still be in a user area.
    async fn resolve_target(
        &self,
        serial: &str,
        prefix: &[&str],
        path: &str,
    ) -> Result<String, AdbError> {
        let (dir, name) = split_path(path);
        let real_dir = self.resolve_dir(serial, prefix, dir).await?;
        let real = format!("{}/{name}", real_dir.trim_end_matches('/'));
        if protected_path(&real) {
            return Err(AdbError::ProtectedPath);
        }
        Ok(real)
    }

    /// The place `path` really is, with its folder resolved on the device
    /// (links followed), when that is in the app and user storage the file
    /// browser may change.
    pub async fn resolve_item(
        &self,
        serial: &str,
        prefix: &[String],
        path: &str,
    ) -> Result<String, AdbError> {
        validate_serial(serial)?;
        let prefix = checked_prefix(prefix)?;
        let path = checked_target(path)?;
        self.resolve_target(serial, &prefix, &path).await
    }

    /// Running processes (`ps -A`) with their memory and average CPU, at
    /// most 5 000. A `ps` that refuses the `RSS` or `%CPU` field (it exits
    /// with an error) is asked again for the old columns.
    pub async fn processes(&self, serial: &str) -> Result<Vec<ProcessInfo>, AdbError> {
        let extended = self
            .shell(serial, &["ps", "-A", "-o", "PID,PPID,USER,S,RSS,%CPU,NAME"])
            .await;
        let out = match extended {
            Ok(out) => out,
            Err(AdbError::Failed { .. }) => {
                self.shell(serial, &["ps", "-A", "-o", "PID,PPID,USER,S,NAME"])
                    .await?
            }
            Err(e) => return Err(e),
        };
        let mut v = parse_ps(&out);
        v.truncate(MAX_ITEMS);
        Ok(v)
    }

    /// Empties the device's log buffers (`logcat -c`).
    pub async fn clear_logcat(&self, serial: &str) -> Result<(), AdbError> {
        validate_serial(serial)?;
        let argv = os(&["-s", serial, "logcat", "-c"]);
        self.exec(&argv, self.timeout).await?.into_stdout()?;
        Ok(())
    }

    /// `kill <pid>` (SIGTERM), then `kill -9` if the process is still there
    /// after `grace`, and says what happened.
    pub async fn terminate_process(
        &self,
        serial: &str,
        pid: u32,
        grace: Duration,
    ) -> Result<KillOutcome, AdbError> {
        let pid = pid.to_string();
        match self.shell(serial, &["kill", &pid]).await {
            Ok(_) => {}
            // Already gone.
            Err(e) if process_gone(&e) => return Ok(KillOutcome::Stopped),
            Err(e) => return Err(e),
        }
        if !self.alive_within(serial, &pid, grace).await? {
            return Ok(KillOutcome::Stopped);
        }
        match self.shell(serial, &["kill", "-9", &pid]).await {
            Ok(_) => {}
            Err(e) if process_gone(&e) => return Ok(KillOutcome::Stopped),
            Err(e) => return Err(e),
        }
        if self
            .alive_within(serial, &pid, grace.min(KILL_RECHECK))
            .await?
        {
            Ok(KillOutcome::StillRunning)
        } else {
            Ok(KillOutcome::Forced)
        }
    }

    /// Whether the process is still alive after up to `wait`, checked every
    /// 250 ms (`kill -0` fails with "No such process" once it is gone). Any
    /// other failure (adb, the device) is an error, not an answer.
    async fn alive_within(
        &self,
        serial: &str,
        pid: &str,
        wait: Duration,
    ) -> Result<bool, AdbError> {
        let end = tokio::time::Instant::now() + wait;
        loop {
            match self.shell(serial, &["kill", "-0", pid]).await {
                Ok(_) => {}
                Err(e) if process_gone(&e) => return Ok(false),
                Err(e) => return Err(e),
            }
            if tokio::time::Instant::now() >= end {
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_millis(250).min(wait)).await;
        }
    }

    /// Restart adbd as root and check it. `Ok(false)` on production builds.
    pub async fn ensure_root(&self, serial: &str) -> Result<bool, AdbError> {
        if !self.root(serial).await? {
            return Ok(false);
        }
        let argv = os(&["-s", serial, "wait-for-device"]);
        self.exec(&argv, WAIT_FOR_DEVICE_TIMEOUT)
            .await?
            .into_stdout()?;
        if self.shell(serial, &["id", "-u"]).await?.trim() == "0" {
            Ok(true)
        } else {
            Err(AdbError::DeviceRefused {
                reason: "adbd is not running as root".to_owned(),
            })
        }
    }

    /// Stream `adb exec-out <args>` into a new file `dest` (which must not
    /// exist). Stops with `TooLarge` past `limits.max_bytes` bytes, and with
    /// `DiskLow` when less than `limits.min_free` is free (checked every
    /// 250 ms). Any error removes
    /// `dest`, and so does dropping the future before it finishes. On unix the
    /// file is created with mode 0600. Returns the bytes written.
    pub async fn exec_out_to_file(
        &self,
        serial: &str,
        args: &[&str],
        dest: &Path,
        limits: TransferLimits,
    ) -> Result<u64, AdbError> {
        let unseen = std::sync::atomic::AtomicU64::new(0);
        self.exec_out_to_file_counted(serial, args, dest, limits, &unseen)
            .await
    }

    /// [`exec_out_to_file`](Self::exec_out_to_file) that adds every byte it
    /// writes to `counter` as it goes, for a progress display.
    pub async fn exec_out_to_file_counted(
        &self,
        serial: &str,
        args: &[&str],
        dest: &Path,
        limits: TransferLimits,
        counter: &std::sync::atomic::AtomicU64,
    ) -> Result<u64, AdbError> {
        self.exec_out_to_file_with(serial, args, dest, limits, counter, false)
            .await
    }

    /// [`exec_out_to_file_counted`](Self::exec_out_to_file_counted) for a
    /// device command that first waits for the user to confirm on the device
    /// screen (`bu backup`): `limits.idle` counts only from the first byte,
    /// so the wait before it is bounded by the 10-minute transfer limit alone.
    pub async fn exec_out_to_file_after_confirm(
        &self,
        serial: &str,
        args: &[&str],
        dest: &Path,
        limits: TransferLimits,
        counter: &std::sync::atomic::AtomicU64,
    ) -> Result<u64, AdbError> {
        self.exec_out_to_file_with(serial, args, dest, limits, counter, true)
            .await
    }

    /// [`exec_out_to_file_counted`](Self::exec_out_to_file_counted) into
    /// `file`, which the caller has just created new and empty at `dest`
    /// (with the access it chose, owner-only for example); `dest` is removed
    /// unless the transfer succeeds.
    pub async fn exec_out_into_file(
        &self,
        serial: &str,
        args: &[&str],
        file: std::fs::File,
        dest: &Path,
        limits: TransferLimits,
        counter: &std::sync::atomic::AtomicU64,
    ) -> Result<u64, AdbError> {
        let mut guard = RemoveOnDrop::new(dest);
        validate_serial(serial)?;
        let file = tokio::fs::File::from_std(file);
        let result = self
            .stream_with_limit(serial, args, file, dest, limits, counter, false)
            .await;
        if result.is_ok() {
            guard.disarm();
        }
        result
    }

    async fn exec_out_to_file_with(
        &self,
        serial: &str,
        args: &[&str],
        dest: &Path,
        limits: TransferLimits,
        counter: &std::sync::atomic::AtomicU64,
        idle_after_first_byte: bool,
    ) -> Result<u64, AdbError> {
        validate_serial(serial)?;
        let mut open = tokio::fs::OpenOptions::new();
        open.write(true).create_new(true);
        // The file holds data from the device: owner-only.
        #[cfg(unix)]
        open.mode(0o600);
        let file = open.open(dest).await?;
        let mut guard = RemoveOnDrop::new(dest);
        let result = self
            .stream_with_limit(
                serial,
                args,
                file,
                dest,
                limits,
                counter,
                idle_after_first_byte,
            )
            .await;
        if result.is_ok() {
            guard.disarm();
        }
        result
    }

    /// Streams `adb exec-out <args>` into `file` within the transfer limit.
    #[allow(clippy::too_many_arguments)]
    async fn stream_with_limit(
        &self,
        serial: &str,
        args: &[&str],
        file: tokio::fs::File,
        dest: &Path,
        limits: TransferLimits,
        counter: &std::sync::atomic::AtomicU64,
        idle_after_first_byte: bool,
    ) -> Result<u64, AdbError> {
        let argv = device_argv(serial, "exec-out", args);
        let run = self.stream_to(&argv, file, dest, limits, counter, idle_after_first_byte);
        match tokio::time::timeout(TRANSFER_TIMEOUT, run).await {
            Ok(r) => r,
            Err(_) => Err(AdbError::Timeout),
        }
    }

    /// Run `adb exec-out <args>` and keep at most `cap` bytes of its output.
    pub async fn exec_out_bytes(
        &self,
        serial: &str,
        args: &[&str],
        cap: usize,
        timeout: Duration,
    ) -> Result<CappedOutput, AdbError> {
        validate_serial(serial)?;
        let argv = device_argv(serial, "exec-out", args);
        match tokio::time::timeout(timeout, self.read_capped(&argv, cap)).await {
            Ok(r) => r,
            Err(_) => Err(AdbError::Timeout),
        }
    }

    async fn read_capped(&self, argv: &[OsString], cap: usize) -> Result<CappedOutput, AdbError> {
        let mut child = self.command(argv).spawn().map_err(AdbError::Spawn)?;
        let (Some(mut stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(AdbError::Spawn(std::io::Error::other("no pipes")));
        };
        let mut err = Capture::default();
        let read = async {
            let mut bytes = Vec::new();
            let mut chunk = vec![0u8; 64 * 1024];
            loop {
                let n = stdout.read(&mut chunk).await?;
                if n == 0 {
                    return Ok::<_, AdbError>((bytes, false));
                }
                let room = cap - bytes.len();
                if n > room {
                    bytes.extend_from_slice(&chunk[..room]);
                    return Ok((bytes, true));
                }
                bytes.extend_from_slice(&chunk[..n]);
            }
        };
        // A killed adb may leave a grandchild holding stderr open: stop
        // waiting for it shortly after stdout is done.
        let result = {
            let drain = err.drain(stderr);
            tokio::pin!(read, drain);
            let mut drained = false;
            let result = loop {
                tokio::select! {
                    r = &mut read => break r,
                    () = &mut drain, if !drained => drained = true,
                }
            };
            // A capped or failed read ends adb at once, before waiting for
            // the last of its stderr.
            if !matches!(result, Ok((_, false))) {
                let _ = child.kill().await;
            }
            if !drained {
                let _ = tokio::time::timeout(DRAIN_GRACE, &mut drain).await;
            }
            result
        };
        let (bytes, truncated) = result?;
        if truncated {
            return Ok(CappedOutput { bytes, truncated });
        }
        let status = child.wait().await.map_err(AdbError::Spawn)?;
        if status.success() {
            Ok(CappedOutput { bytes, truncated })
        } else {
            Err(AdbError::Failed {
                code: status.code(),
                stderr: trim_to(err.text().trim(), STDERR_IN_ERROR_CAP),
            })
        }
    }

    async fn stream_to(
        &self,
        argv: &[OsString],
        mut file: tokio::fs::File,
        dest: &Path,
        limits: TransferLimits,
        counter: &std::sync::atomic::AtomicU64,
        idle_after_first_byte: bool,
    ) -> Result<u64, AdbError> {
        let mut child = self.command(argv).spawn().map_err(AdbError::Spawn)?;
        let (Some(mut stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(AdbError::Spawn(std::io::Error::other("no pipes")));
        };
        let mut err = Capture::default();
        let written = {
            let copy = async {
                let mut total = 0u64;
                let mut chunk = vec![0u8; 64 * 1024];
                let mut every = tokio::time::interval(WATCH_EVERY);
                // Far enough off to never fire when there is no idle limit.
                let never = Duration::from_secs(365 * 24 * 60 * 60);
                let idle = limits.idle.unwrap_or(never);
                let mut last_byte = tokio::time::Instant::now();
                loop {
                    // Before the first byte of a confirmed command, only the
                    // overall transfer limit applies.
                    let wait = if idle_after_first_byte && total == 0 {
                        never
                    } else {
                        idle
                    };
                    let stalled = tokio::time::sleep_until(last_byte + wait);
                    let n = tokio::select! {
                        n = stdout.read(&mut chunk) => n?,
                        () = stalled => {
                            let _ = child.kill().await;
                            return Err(AdbError::Stalled);
                        }
                        _ = every.tick() => {
                            if let Err(e) = over_limits(dest, total, limits, &aemu_platform::free_space) {
                                let _ = child.kill().await;
                                return Err(e);
                            }
                            continue;
                        }
                    };
                    if n == 0 {
                        break;
                    }
                    last_byte = tokio::time::Instant::now();
                    total += n as u64;
                    counter.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    if total > limits.max_bytes {
                        let _ = child.kill().await;
                        return Err(AdbError::TooLarge {
                            limit: limits.max_bytes,
                        });
                    }
                    file.write_all(&chunk[..n]).await?;
                }
                file.flush().await?;
                Ok(total)
            };
            // A killed adb may leave a grandchild holding stderr open: stop
            // waiting for it shortly after stdout is done.
            let drain = err.drain(stderr);
            tokio::pin!(copy, drain);
            let mut drained = false;
            let written = loop {
                tokio::select! {
                    w = &mut copy => break w,
                    () = &mut drain, if !drained => drained = true,
                }
            };
            if !drained {
                let _ = tokio::time::timeout(DRAIN_GRACE, &mut drain).await;
            }
            written
        };
        if written.is_err() {
            // Whatever stopped the copy, adb is gone before the caller
            // removes the file it was writing.
            let _ = child.kill().await;
        }
        let written = written?;
        let status = child.wait().await.map_err(AdbError::Spawn)?;
        if status.success() {
            Ok(written)
        } else {
            Err(AdbError::Failed {
                code: status.code(),
                stderr: trim_to(err.text().trim(), STDERR_IN_ERROR_CAP),
            })
        }
    }
}

/// The shell function `aemu_inside PATH PACKAGE` of [`DEX_PULL_SCRIPT`]
/// (M7 D6.2): true when `PATH` lies in `PACKAGE`'s own folders
/// (`/data/data/<pkg>/…`, `/data/user/<n>/<pkg>/…`), under `/data/app/` or
/// under `/data/local/tmp/`, but never in our own `/data/local/tmp/aemu-*`
/// folders (Frida's binaries and runs, uploads).
macro_rules! dex_inside_fn {
    () => {
        concat!(
            r#"aemu_inside() { case $1 in /data/data/"$2"/?*|/data/app/?*) return 0;; "#,
            r#"/data/local/tmp/aemu-*) return 1;; /data/local/tmp/?*) return 0;; /data/user/*) ;; "#,
            r#"*) return 1;; esac; aemu_r=${1#/data/user/}; aemu_u=${aemu_r%%/*}; "#,
            r#"case $aemu_u in ''|*[!0-9]*) return 1;; esac; "#,
            r#"case ${aemu_r#*/} in "$2"/?*) return 0;; esac; return 1; }; "#,
        )
    };
}

/// The device script that copies one file a DEX dump run found (M7 D6.2,
/// D6.3), checking and reading in one go: `$1` is the path, `$2` the app's
/// package, `$3` the most bytes, `$4` the marker printed after a whole
/// copy; alone, `$5` says it was refused (a path with `//`, `.` or `..`,
/// outside the app's folders, not a regular file, or one that opens
/// elsewhere) and `$6` that it is over `$3` bytes; `$7` is
/// [`DEX_READ_SCRIPT`] (`$0` is the placeholder `sh`).
///
/// Run as root, it never opens the file itself: it picks the reader's uid
/// (the app's own, the owner of its data folder, for the app's folders; the
/// shell user's under `/data/local/tmp/`; root only under `/data/app/`,
/// which the app can't change) and runs [`DEX_READ_SCRIPT`] as that uid
/// through `su`, so a FIFO or a link the app swaps in reaches only what the
/// app could read itself (final review item 5).
pub const DEX_PULL_SCRIPT: &str = concat!(
    dex_inside_fn!(),
    r#"case $3 in ''|*[!0-9]*) printf %s "$5"; exit 0;; esac; "#,
    r#"case $1 in *//*|*/../*|*/..|*/./*|*/.) printf %s "$5"; exit 0;; esac; "#,
    r#"if aemu_inside "$1" "$2" && [ -f "$1" ]; then :; else printf %s "$5"; exit 0; fi; "#,
    r#"case $1 in /data/app/?*) aemu_u=0;; /data/local/tmp/?*) aemu_u=2000;; "#,
    r#"/data/data/*) aemu_u=$(stat -c %u /data/data/"$2") || { printf %s "$5"; exit 0; };; "#,
    r#"*) aemu_r=${1#/data/user/}; aemu_n=${aemu_r%%/*}; "#,
    r#"aemu_u=$(stat -c %u /data/user/"$aemu_n"/"$2") || { printf %s "$5"; exit 0; };; esac; "#,
    r#"case $aemu_u in ''|*[!0-9]*) printf %s "$5"; exit 0;; esac; "#,
    r#"case $aemu_u in 0|2000) ;; *) [ "$aemu_u" -ge 10000 ] || { printf %s "$5"; exit 0; };; esac; "#,
    r#"exec su "$aemu_u" sh -c "$7" aemu-dex-read "$1" "$2" "$3" "$4" "$5" "$6" "$aemu_u""#,
);

/// The reader [`DEX_PULL_SCRIPT`] runs as the uid it picked (`$7`; any
/// other uid exits 125 and reads nothing), with the same `$1` to `$6`. The
/// file is opened once as fd 3, and where that fd really leads
/// (`/proc/$$/fd/3`) is checked again, so a link or a swapped folder can't
/// make it read anything else.
pub const DEX_READ_SCRIPT: &str = concat!(
    r#"[ "$(id -u)" = "$7" ] || exit 125; "#,
    dex_inside_fn!(),
    r#"exec 3<"$1"; "#,
    r#"aemu_at=$(readlink /proc/$$/fd/3) || { printf %s "$5"; exit 0; }; "#,
    r#"if aemu_inside "$aemu_at" "$2" && [ -f /proc/$$/fd/3 ]; then :; else printf %s "$5"; exit 0; fi; "#,
    r#"aemu_s=$(stat -L -c %s /proc/$$/fd/3) || { printf %s "$5"; exit 0; }; "#,
    r#"[ "$aemu_s" -le "$3" ] || { printf %s "$6"; exit 0; }; "#,
    r#"cat <&3 && printf %s "$4""#,
);

/// The device script that removes one DEX dump run's folder (M7 D6.3) as
/// root: `$1` is the app's package, `$2` the folder's name
/// (`aemu-dex-<lower hex>`). For each `/data/user/<n>/<pkg>/cache/<name>`
/// and `/data/data/<pkg>/cache/<name>` that is a real folder, a subshell
/// enters its parent (`cd -P`), checks that the folder it now holds is
/// that app's cache, and removes `./<name>` there with what it holds: the
/// path is never used again after the check, so a `cache` the app swaps
/// for a link changes nothing. Prints `ok`, `error arguments` or
/// `error remove`.
pub const DEX_DIR_REMOVE_SCRIPT: &str = concat!(
    r#"case $1 in ''|*[!A-Za-z0-9_.]*) echo 'error arguments'; exit 0;; esac; "#,
    r#"case $2 in aemu-dex-?*) ;; *) echo 'error arguments'; exit 0;; esac; "#,
    r#"case ${2#aemu-dex-} in *[!0-9a-f]*) echo 'error arguments'; exit 0;; esac; "#,
    r#"for d in /data/user/*/"$1"/cache/"$2" /data/data/"$1"/cache/"$2"; do "#,
    r#"if [ -d "$d" ] && [ ! -L "$d" ]; then "#,
    r#"(cd -P -- "${d%/*}" 2>/dev/null || exit 3; p=$(pwd -P) || exit 3; "#,
    r#"case $p in /data/data/"$1"/cache|/data/user/[0-9]*/"$1"/cache) ;; *) exit 3;; esac; "#,
    r#"if [ -d "./$2" ] && [ ! -L "./$2" ]; then :; else exit 3; fi; "#,
    r#"rm -rf -- "./$2" || exit 4); "#,
    r#"[ $? = 4 ] && { echo 'error remove'; exit 0; }; fi; done; echo ok"#,
);

/// The device-up sweep of DEX dump folders an earlier run left (M7 D6.3):
/// as root, every `aemu-dex-<lower hex>` folder right in an app's
/// `cache/` (found by `find`, which never follows a link) is removed
/// relative to its parent, entered with `cd -P` and checked to be the
/// folder `find` named (a `cache` swapped for a link is skipped). Prints
/// `ok`.
pub const DEX_DIR_SWEEP_SCRIPT: &str = concat!(
    r#"find /data/user/*/*/cache -maxdepth 1 -name 'aemu-dex-*' -type d 2>/dev/null | "#,
    r#"while IFS= read -r d; do n=${d##*/}; case $n in aemu-dex-?*) ;; *) continue;; esac; "#,
    r#"case ${n#aemu-dex-} in *[!0-9a-f]*) continue;; esac; "#,
    r#"case $d in /data/user/*/*/cache/"$n") ;; *) continue;; esac; "#,
    r#"(cd -P -- "${d%/*}" 2>/dev/null || exit 3; p=$(pwd -P) || exit 3; "#,
    // User 0's folder is a link to /data/data: its cache resolves there.
    r#"c=${d%/*}; a=${c%/cache}; k=${a##*/}; u=${a%/*}; u=${u##*/}; "#,
    r#"[ "$p" = "$c" ] || { [ "$u" = 0 ] && [ "$p" = "/data/data/$k/cache" ]; } || exit 3; "#,
    r#"if [ -d "./$n" ] && [ ! -L "./$n" ]; then rm -rf -- "./$n"; fi); done; echo ok"#,
);

/// Whether `s` is a DEX dump folder's name: `aemu-dex-` and 1 to 64 lower
/// hex digits.
pub fn is_dex_dir_name(s: &str) -> bool {
    s.strip_prefix("aemu-dex-").is_some_and(|hex| {
        (1..=64).contains(&hex.len())
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Whether `s` is a marker of ours: 8 to 64 hex digits.
fn is_marker(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The `exec-out` arguments of [`DEX_PULL_SCRIPT`] for `path` of `package`
/// (`None` when an argument would be refused: a path that isn't plain
/// absolute text of at most 4 096 bytes, a bad package name or marker).
pub fn dex_pull_args(
    path: &str,
    package: &str,
    max: u64,
    ok: &str,
    refused: &str,
    too_big: &str,
) -> Option<Vec<String>> {
    let plain = path.starts_with('/')
        && path.len() <= 4096
        && !path.chars().any(|c| c.is_control() || c == '\u{7f}');
    if !plain || !crate::valid_package_name(package) {
        return None;
    }
    if ![ok, refused, too_big].iter().all(|m| is_marker(m)) || ok == refused || ok == too_big {
        return None;
    }
    Some(
        [
            "sh",
            "-c",
            DEX_PULL_SCRIPT,
            "sh",
            path,
            package,
            &max.to_string(),
            ok,
            refused,
            too_big,
            DEX_READ_SCRIPT,
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect(),
    )
}

/// The `shell` arguments of [`DEX_DIR_REMOVE_SCRIPT`] (`None` for a bad
/// package or folder name).
pub fn dex_dir_remove_args(package: &str, dir: &str) -> Option<Vec<String>> {
    if !crate::valid_package_name(package) || !is_dex_dir_name(dir) {
        return None;
    }
    Some(
        ["sh", "-c", DEX_DIR_REMOVE_SCRIPT, "sh", package, dir]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    )
}

/// The `shell` arguments of [`DEX_DIR_SWEEP_SCRIPT`].
pub fn dex_dir_sweep_args() -> Vec<String> {
    ["sh", "-c", DEX_DIR_SWEEP_SCRIPT]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Whether the file is a tar archive (`ustar` at offset 257).
pub fn is_tar(path: &Path) -> bool {
    use std::io::Read;
    let mut buf = [0u8; 262];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok()
        && &buf[257..262] == b"ustar"
}

/// The first line of a file, from at most its first 200 bytes (lossy).
pub fn first_line(path: &Path) -> String {
    use std::io::Read;
    let mut buf = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(200).read_to_end(&mut buf));
    if read.is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf);
    text.lines().next().unwrap_or("").trim_end().to_owned()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use aemu_testkit::fixtures::{
        FIND_RECENT_LS, INSTALL_NO_ABIS, INSTALL_SUCCESS, LS_LA_SDCARD, LS_LABZ_APPDATA,
    };
    use aemu_testkit::scripts::{AdbRule, argv_words as argv, scripted_adb};
    use std::path::PathBuf;

    const S: &str = "emulator-5554";

    fn adb_with(tmp: &Path, rules: &[AdbRule]) -> (Adb, std::path::PathBuf) {
        let (bin, log) = scripted_adb(tmp, rules);
        (Adb::new(bin, 5137, vec![]), log)
    }

    fn cap(max_bytes: u64) -> TransferLimits {
        TransferLimits {
            max_bytes,
            min_free: 0,
            idle: None,
        }
    }

    #[tokio::test]
    async fn global_settings_are_read_written_and_deleted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = tmp.path().join("global");
        let rules = aemu_testkit::scripts::global_settings_rules(&store);
        let (adb, log) = adb_with(tmp.path(), &rules);
        assert_eq!(adb.get_global_setting(S, "http_proxy").await.unwrap(), None);
        adb.put_global_setting(S, "http_proxy", "10.0.2.2:41234")
            .await
            .unwrap();
        assert_eq!(
            adb.get_global_setting(S, "http_proxy").await.unwrap(),
            Some("10.0.2.2:41234".to_owned())
        );
        adb.delete_global_setting(S, "http_proxy").await.unwrap();
        assert_eq!(adb.get_global_setting(S, "http_proxy").await.unwrap(), None);
        let lines = argv(&log);
        assert!(
            lines.windows(5).any(|w| w
                == [
                    "'settings'",
                    "'put'",
                    "'global'",
                    "'http_proxy'",
                    "'10.0.2.2:41234'"
                ]),
            "{lines:?}"
        );
    }

    #[tokio::test]
    async fn setting_values_are_validated() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for key in [
            "",
            "HTTP_PROXY",
            "http-proxy",
            "a;b",
            "http proxy",
            &"a".repeat(65),
        ] {
            assert!(
                matches!(
                    adb.get_global_setting(S, key).await,
                    Err(AdbError::InvalidSetting)
                ),
                "{key:?}"
            );
            assert!(matches!(
                adb.delete_global_setting(S, key).await,
                Err(AdbError::InvalidSetting)
            ));
        }
        for value in [
            "",
            "10.0.2.2:1 ",
            "a;reboot",
            "$(id)",
            "a'b",
            "x\ny",
            &"1".repeat(65),
        ] {
            assert!(
                matches!(
                    adb.put_global_setting(S, "http_proxy", value).await,
                    Err(AdbError::InvalidSetting)
                ),
                "{value:?}"
            );
        }
        adb.put_global_setting(S, "http_proxy", "10.0.2.2:8080")
            .await
            .expect("a proxy value is fine");
        // Nothing refused reached adb.
        assert_eq!(argv(&log).iter().filter(|l| *l == "shell").count(), 1);
    }

    #[tokio::test]
    async fn a_read_setting_is_one_plain_capped_line() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let long = format!("10.0.2.2:1\u{1b}[2J{}\nsecond\n", "x".repeat(400));
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*\"'settings' 'get'\"*", &long)]);
        let v = adb
            .get_global_setting(S, "http_proxy")
            .await
            .unwrap()
            .unwrap();
        assert!(v.starts_with("10.0.2.2:1"), "{v}");
        assert!(!v.contains('\u{1b}') && !v.contains("second"), "{v}");
        assert_eq!(v.chars().count(), MAX_SETTING_VALUE);
    }

    #[tokio::test]
    async fn a_transfer_that_stops_sending_is_ended_after_its_idle_limit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "start").then("sleep 5; printf end")],
        );
        let dest = tmp.path().join("out.bin");
        let limits = TransferLimits {
            idle: Some(Duration::from_millis(300)),
            ..cap(1_000_000)
        };
        let started = std::time::Instant::now();
        let err = adb
            .exec_out_to_file(S, &["x"], &dest, limits)
            .await
            .expect_err("stalled");
        assert!(matches!(err, AdbError::Stalled), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(3), "stopped early");
        assert!(!dest.exists(), "the partial file is removed");
        // Without an idle limit a pause is waited out.
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "a").then("sleep 0.5; printf b")],
        );
        let n = adb
            .exec_out_to_file(S, &["x"], &dest, cap(100))
            .await
            .expect("a pause without a limit is fine");
        assert_eq!(n, 2);
    }

    #[tokio::test]
    async fn the_idle_limit_after_a_confirmation_starts_with_the_first_byte() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // The device waits (the user reads its question) before it sends.
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("sleep 0.8; printf ab")],
        );
        let dest = tmp.path().join("out.bin");
        let limits = TransferLimits {
            idle: Some(Duration::from_millis(300)),
            ..cap(1_000_000)
        };
        let unseen = std::sync::atomic::AtomicU64::new(0);
        let n = adb
            .exec_out_to_file_after_confirm(S, &["x"], &dest, limits, &unseen)
            .await
            .expect("the wait before the first byte is not a stall");
        assert_eq!(n, 2);
        assert_eq!(unseen.load(std::sync::atomic::Ordering::Relaxed), 2);
        // Once data flows, a pause longer than the limit is a stall.
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "a").then("sleep 5; printf b")],
        );
        let dest = tmp.path().join("out2.bin");
        let started = std::time::Instant::now();
        let err = adb
            .exec_out_to_file_after_confirm(S, &["x"], &dest, limits, &unseen)
            .await
            .expect_err("stalled after the first byte");
        assert!(matches!(err, AdbError::Stalled), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(!dest.exists());
    }

    fn ends(a: &[String], tail: &[&str]) -> bool {
        a.ends_with(&tail.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[tokio::test]
    async fn install_apk_argv_and_success() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*install*", INSTALL_SUCCESS)]);
        adb.install_apk(S, Path::new("/tmp/a b.apk"))
            .await
            .expect("installed");
        assert_eq!(
            argv(&log),
            ["-P", "5137", "-s", S, "install", "-r", "-t", "/tmp/a b.apk"]
        );
    }

    /// A patched build (M7 D19.8) goes on with no `-r` and no `-d`: one
    /// file with `install`, a base with its splits with `install-multiple`.
    #[tokio::test]
    async fn install_multiple_argv_never_replaces_or_downgrades() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*install*", INSTALL_SUCCESS)]);
        adb.install_multiple(S, &[PathBuf::from("/tmp/a b.apk")])
            .await
            .expect("installed");
        assert_eq!(
            argv(&log),
            ["-P", "5137", "-s", S, "install", "-t", "/tmp/a b.apk"]
        );
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*install*", INSTALL_SUCCESS)]);
        let files = [
            PathBuf::from("/p/base.apk"),
            PathBuf::from("-split1.apk"),
            PathBuf::from("/p/split2.apk"),
        ];
        adb.install_multiple(S, &files).await.expect("installed");
        assert_eq!(
            argv(&log),
            [
                "-P",
                "5137",
                "-s",
                S,
                "install-multiple",
                "-t",
                "/p/base.apk",
                "./-split1.apk",
                "/p/split2.apk"
            ]
        );
        assert!(!argv(&log).iter().any(|w| w == "-r" || w == "-d"));
        // Nothing to install is refused before adb runs.
        let before = argv(&log).len();
        assert!(adb.install_multiple(S, &[]).await.is_err());
        assert_eq!(argv(&log).len(), before);
        // A failure is the device's reason.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*install*", INSTALL_NO_ABIS).exit(1)],
        );
        let err = adb.install_multiple(S, &files).await.expect_err("refused");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason == "INSTALL_FAILED_NO_MATCHING_ABIS"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn uninstall_is_pm_uninstall_and_needs_success() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*\"'pm' 'uninstall'\"*", "Success\n")],
        );
        adb.uninstall(S, "com.a").await.expect("uninstalled");
        let words = argv(&log);
        let at = words.iter().position(|w| w == "shell").expect("shell sent");
        assert_eq!(words[at + 1..], ["'pm'", "'uninstall'", "'com.a'"]);
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok(
                "*\"'pm' 'uninstall'\"*",
                "Failure [DELETE_FAILED_INTERNAL_ERROR]\n",
            )],
        );
        let err = adb.uninstall(S, "com.a").await.expect_err("refused");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("DELETE_FAILED_INTERNAL_ERROR")),
            "{err:?}"
        );
        // A bad package name never reaches the device.
        let (adb, log) = adb_with(tmp.path(), &[]);
        let before = argv(&log).len();
        assert!(adb.uninstall(S, "com.a; rm").await.is_err());
        assert_eq!(argv(&log).len(), before);
    }

    #[tokio::test]
    async fn install_apk_failure_is_device_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*install*", INSTALL_NO_ABIS).exit(1)],
        );
        let err = adb
            .install_apk(S, Path::new("/tmp/a.apk"))
            .await
            .expect_err("refused");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason == "INSTALL_FAILED_NO_MATCHING_ABIS"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn dash_local_paths_cannot_become_options() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*install*", INSTALL_SUCCESS)]);
        adb.install_apk(S, Path::new("-r.apk")).await.expect("ok");
        assert_eq!(argv(&log).last().map(String::as_str), Some("./-r.apk"));
    }

    #[test]
    fn packages_with_versions_are_parsed() {
        let text = "package:com.example.app versionCode:42 uid:10190\n\
                    package:com.two uid:10200,1010200 versionCode:7\n\
                    package:bad/name versionCode:1 uid:1\n\
                    package:com.three versionCode:x uid:-1\n\
                    garbage\n";
        let rows = parse_packages_with_versions(text, true);
        assert_eq!(
            rows,
            vec![
                AppVersionRow {
                    package: "com.example.app".into(),
                    version_code: Some(42),
                    uid: Some(10190),
                    system: true,
                },
                AppVersionRow {
                    package: "com.two".into(),
                    version_code: Some(7),
                    uid: Some(10200),
                    system: true,
                },
                AppVersionRow {
                    package: "com.three".into(),
                    version_code: None,
                    uid: None,
                    system: true,
                },
            ]
        );
    }

    #[test]
    fn packages_with_versions_mutations_never_panic() {
        let base = "package:com.example.app versionCode:42 uid:10190\n\
                    package:com.b versionCode:1 uid:2\n";
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for cut in 0..=base.len() {
            let _ = parse_packages_with_versions(base.get(..cut).unwrap_or(base), false);
        }
        for _ in 0..5_000 {
            let mut bytes = base.as_bytes().to_vec();
            for _ in 0..1 + next() % 6 {
                let at = (next() as usize) % bytes.len();
                bytes[at] = (next() & 0xff) as u8;
            }
            let text = String::from_utf8_lossy(&bytes);
            for row in parse_packages_with_versions(&text, false) {
                assert!(valid_package_name(&row.package));
            }
        }
        let many = "package:com.x versionCode:1 uid:1\n".repeat(MAX_APP_LINES + 10);
        assert_eq!(
            parse_packages_with_versions(&many, false).len(),
            MAX_APP_LINES
        );
    }

    #[tokio::test]
    async fn packages_with_versions_runs_both_listings_capped() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user: String = (0..1_500)
            .map(|i| format!("package:com.user.a{i} versionCode:{i} uid:{}\n", 10_000 + i))
            .collect();
        let system: String = (0..1_000)
            .map(|i| format!("package:android.sys.a{i} versionCode:1 uid:1000\n"))
            .collect();
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                AdbRule::ok("*\"'--show-versioncode' '-3'\"*", &user),
                AdbRule::ok("*\"'--show-versioncode' '-s'\"*", &system),
            ],
        );
        let (rows, more) = adb.packages_with_versions(S).await.expect("ok");
        assert_eq!(rows.len(), MAX_APP_ROWS);
        assert!(more);
        assert!(rows.windows(2).all(|w| w[0].package < w[1].package));
        assert!(rows.iter().any(|r| r.system) && rows.iter().any(|r| !r.system));
        let a = argv(&log);
        for flag in ["'-3'", "'-s'"] {
            assert!(
                a.windows(6).any(|w| w
                    == [
                        "'pm'",
                        "'list'",
                        "'packages'",
                        "'-U'",
                        "'--show-versioncode'",
                        flag
                    ]),
                "{a:?}"
            );
        }
    }

    #[tokio::test]
    async fn list_packages_third_party_flag() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        adb.list_packages(S, false).await.expect("ok");
        assert!(ends(
            &argv(&log),
            &["'pm'", "'list'", "'packages'", "'-f'", "'-3'"]
        ));
        let tmp2 = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp2.path(), &[]);
        adb.list_packages(S, true).await.expect("ok");
        let a = argv(&log);
        assert!(ends(&a, &["'pm'", "'list'", "'packages'", "'-f'"]));
        assert!(!a.contains(&"'-3'".to_owned()));
    }

    #[tokio::test]
    async fn launch_without_launcher_activity_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok(
                "*monkey*",
                "** No activities found to run, monkey aborted.\n",
            )],
        );
        let err = adb
            .launch_app(S, "com.example.notes")
            .await
            .expect_err("no");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason == "no launcher activity"),
            "{err:?}"
        );
        assert!(ends(
            &argv(&log),
            &[
                "'monkey'",
                "'-p'",
                "'com.example.notes'",
                "'-c'",
                "'android.intent.category.LAUNCHER'",
                "'1'"
            ]
        ));
    }

    #[tokio::test]
    async fn huge_dump_is_capped() {
        use crate::{MAX_DUMP_BYTES, parse_dumpsys_package};
        let tmp = tempfile::tempdir().expect("tempdir");
        let fixture = aemu_testkit::fixtures::DUMPSYS_PACKAGE_NOTES;
        let script = format!("cat <<'EOF'\n{fixture}EOF\nyes x | head -c 3145728");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", "").then(&script)]);
        let dump = adb.app_dump(S, "com.example.notes").await.expect("dump");
        assert_eq!(dump.text.len(), MAX_DUMP_BYTES);
        assert!(dump.cut);
        let info = parse_dumpsys_package(&dump.text, "com.example.notes").expect("still parses");
        assert_eq!(info.version_code, 42);
    }

    #[tokio::test]
    async fn app_dump_asks_dumpsys_package() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", "Packages:\n")]);
        let dump = adb.app_dump(S, "com.example.notes").await.expect("dump");
        assert_eq!(dump.text, "Packages:\n");
        assert!(!dump.cut);
        assert!(ends(
            &argv(&log),
            &["'dumpsys'", "'package'", "'com.example.notes'"]
        ));
    }

    /// A report longer than its cap is kept up to the cap and says so.
    #[tokio::test]
    async fn app_dump_and_app_ops_say_when_they_were_cut() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("head -c 3000000 /dev/zero | tr '\\000' x")],
        );
        let dump = adb.app_dump(S, "com.example.notes").await.expect("dump");
        assert!(dump.cut);
        assert_eq!(dump.text.len(), crate::MAX_DUMP_BYTES);
        let ops = adb.app_ops(S, "com.example.notes").await.expect("ops");
        assert!(ops.cut);
        assert_eq!(ops.text.len(), MAX_APP_OPS_BYTES);
    }

    const GRANT_REFUSAL: &str = "Exception occurred while executing 'grant':\njava.lang.SecurityException: Permission android.permission.INTERNET requested by com.example.notes is not a changeable permission type\n";

    #[tokio::test]
    async fn grant_argv_is_one_entry_per_value() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let perm = "android.permission.CAMERA";
        adb.set_permission(S, "com.example.notes", perm, true)
            .await
            .expect("ok");
        assert!(ends(
            &argv(&log),
            &[
                "'pm'",
                "'grant'",
                "'com.example.notes'",
                "'android.permission.CAMERA'"
            ]
        ));
        adb.set_permission(S, "com.example.notes", perm, false)
            .await
            .expect("ok");
        assert!(ends(
            &argv(&log),
            &[
                "'pm'",
                "'revoke'",
                "'com.example.notes'",
                "'android.permission.CAMERA'"
            ]
        ));
    }

    #[tokio::test]
    async fn bad_permission_names_are_refused_before_adb() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for bad in ["CAMERA;reboot", "-x", "", "a b", "a\nb"] {
            assert!(
                matches!(
                    adb.set_permission(S, "com.example.notes", bad, true).await,
                    Err(AdbError::InvalidPermission)
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            adb.set_permission(S, "x; sh", "android.permission.CAMERA", true)
                .await,
            Err(AdbError::InvalidPackage)
        ));
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn a_refused_grant_carries_the_devices_reason() {
        for exit in [0, 255] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (adb, _) = adb_with(
                tmp.path(),
                &[AdbRule::ok("*\"'pm' 'grant'\"*", GRANT_REFUSAL).exit(exit)],
            );
            let err = adb
                .set_permission(S, "com.example.notes", "android.permission.INTERNET", true)
                .await
                .expect_err("refused");
            assert!(
                matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("not a changeable permission type")),
                "{err:?}"
            );
        }
    }

    #[tokio::test]
    async fn set_op_argv_and_name_checks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        adb.set_app_op(S, "com.example.notes", "COARSE_LOCATION", AppOpMode::Deny)
            .await
            .expect("ok");
        assert!(ends(
            &argv(&log),
            &[
                "'cmd'",
                "'appops'",
                "'set'",
                "'com.example.notes'",
                "'COARSE_LOCATION'",
                "'deny'"
            ]
        ));
    }

    #[tokio::test]
    async fn set_op_refuses_lowercase_or_odd_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for bad in ["camera", "CAMERA;reboot", "-A", "", "A B"] {
            assert!(
                matches!(
                    adb.set_app_op(S, "com.example.notes", bad, AppOpMode::Allow)
                        .await,
                    Err(AdbError::InvalidAppOp)
                ),
                "{bad:?}"
            );
        }
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn app_ops_asks_cmd_appops_get() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok(
                "*exec-out*",
                aemu_testkit::fixtures::APPOPS_GET_NOTES,
            )],
        );
        let ops = adb.app_ops(S, "com.example.notes").await.expect("ops");
        assert!(ops.text.contains("COARSE_LOCATION: ignore"));
        assert!(!ops.cut);
        assert!(ends(
            &argv(&log),
            &["'cmd'", "'appops'", "'get'", "'com.example.notes'"]
        ));
    }

    #[tokio::test]
    async fn a_refusal_reason_is_plain_text() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*\"'pm' 'revoke'\"*", "bad \u{202e}name\u{7}\n").exit(1)],
        );
        let err = adb
            .set_permission(S, "com.example.notes", "android.permission.CAMERA", false)
            .await
            .expect_err("refused");
        let AdbError::DeviceRefused { reason } = err else {
            panic!("{err:?}");
        };
        assert!(
            !reason.contains('\u{202e}') && !reason.contains('\u{7}'),
            "{reason:?}"
        );
    }

    #[tokio::test]
    async fn an_adb_failure_is_not_an_answer_about_debuggable() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*run-as*", "")
                .then("echo 'error: device offline' >&2")
                .exit(1)],
        );
        assert!(adb.is_debuggable(S, "com.example.notes").await.is_err());
    }

    #[tokio::test]
    async fn debuggable_is_whether_run_as_works() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        assert!(adb.is_debuggable(S, "com.example.notes").await.expect("ok"));
        assert!(ends(
            &argv(&log),
            &["'run-as'", "'com.example.notes'", "'true'"]
        ));
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*run-as*", "")
                .then("echo 'run-as: package not debuggable: com.example.notes' >&2")
                .exit(1)],
        );
        assert!(!adb.is_debuggable(S, "com.example.notes").await.expect("ok"));
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*run-as*", "")
                .then("echo 'adb: device offline' >&2")
                .exit(1)],
        );
        assert!(adb.is_debuggable(S, "com.example.notes").await.is_err());
        assert!(matches!(
            adb.is_debuggable(S, "x; sh").await,
            Err(AdbError::InvalidPackage)
        ));
    }

    #[tokio::test]
    async fn bad_package_is_refused_before_adb() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        assert!(matches!(
            adb.app_dump(S, "com.x; reboot").await,
            Err(AdbError::InvalidPackage)
        ));
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn invalid_package_never_spawns() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let bad = "com.x; reboot";
        assert!(matches!(
            adb.launch_app(S, bad).await,
            Err(AdbError::InvalidPackage)
        ));
        assert!(matches!(
            adb.force_stop(S, bad).await,
            Err(AdbError::InvalidPackage)
        ));
        assert!(matches!(
            adb.apk_paths(S, bad).await,
            Err(AdbError::InvalidPackage)
        ));
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn force_stop_user_names_the_user_and_checks_the_package() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        adb.force_stop_user(S, "com.x", 10).await.expect("stopped");
        let words = argv(&log);
        let at = words.iter().position(|w| w == "shell").expect("shell sent");
        // One quoted device line, each value its own word.
        assert_eq!(
            words[at + 1..at + 6],
            ["'am'", "'force-stop'", "'--user'", "'10'", "'com.x'"],
            "{words:?}"
        );
        let (adb, log) = adb_with(tmp.path(), &[]);
        let before = argv(&log).len();
        assert!(matches!(
            adb.force_stop_user(S, "com.x; reboot", 0).await,
            Err(AdbError::InvalidPackage)
        ));
        assert_eq!(argv(&log).len(), before, "nothing is sent");
    }

    const ALIVE: &str = "*\"'kill' '-0' '42'\"*";
    /// What the device prints when `kill` finds no such process.
    const GONE: &str = "echo 'kill: 42: No such process' >&2";

    #[tokio::test]
    async fn a_process_that_ends_after_sigterm_is_stopped() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok(ALIVE, "").then(GONE).exit(1)]);
        let out = adb
            .terminate_process(S, 42, Duration::from_millis(300))
            .await;
        assert_eq!(out.expect("kill"), KillOutcome::Stopped);
        assert!(
            !argv(&log).iter().any(|a| a.contains("-9")),
            "{:?}",
            argv(&log)
        );
    }

    #[tokio::test]
    async fn a_process_that_ignores_sigterm_gets_sigkill() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Alive until the -9 arrives.
        let flag = tmp.path().join("killed");
        let rules = [
            AdbRule::ok("*\"'kill' '-9' '42'\"*", "").then(&format!("touch '{}'", flag.display())),
            AdbRule::ok(ALIVE, "")
                .then(&format!("[ -e '{}' ] && {GONE} && exit 1", flag.display())),
        ];
        let (adb, log) = adb_with(tmp.path(), &rules);
        let out = adb
            .terminate_process(S, 42, Duration::from_millis(300))
            .await;
        assert_eq!(out.expect("kill"), KillOutcome::Forced);
        assert!(argv(&log).iter().any(|a| a.contains("-9")));
    }

    #[tokio::test]
    async fn a_process_that_survives_sigkill_is_reported() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok(ALIVE, "")]);
        let out = adb
            .terminate_process(S, 42, Duration::from_millis(300))
            .await;
        assert_eq!(out.expect("kill"), KillOutcome::StillRunning);
    }

    #[tokio::test]
    async fn a_failing_check_that_is_not_about_the_process_is_an_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // The check itself fails (the device went away): not "Stopped".
        let rules = [AdbRule::ok(ALIVE, "")
            .then("echo 'error: device offline' >&2")
            .exit(1)];
        let (adb, _) = adb_with(tmp.path(), &rules);
        let out = adb
            .terminate_process(S, 42, Duration::from_millis(300))
            .await;
        assert!(
            matches!(&out, Err(AdbError::Failed { stderr, .. }) if stderr.contains("offline")),
            "{out:?}"
        );
    }

    #[tokio::test]
    async fn a_process_that_is_already_gone_when_killed_counts_as_stopped() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rules = [AdbRule::ok("*\"'kill' '42'\"*", "").then(GONE).exit(1)];
        let (adb, _) = adb_with(tmp.path(), &rules);
        let out = adb
            .terminate_process(S, 42, Duration::from_millis(300))
            .await;
        assert_eq!(out.expect("kill"), KillOutcome::Stopped);
    }

    #[tokio::test]
    async fn clearing_the_log_runs_logcat_c() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        adb.clear_logcat(S).await.expect("clear");
        assert_eq!(argv(&log), ["-P", "5137", "-s", S, "logcat", "-c"]);
    }

    #[tokio::test]
    async fn push_bytes_uses_the_final_name() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // The fake adb records the pushed file's content and permissions
        // while it still exists.
        let rules = [AdbRule::ok("*\" push \"*", "").then(
            r#"for a; do l=$p; p=$a; done; cat "$l" > "$0.content"; ls -ld "$(dirname "$l")" | cut -c1-10 > "$0.mode""#,
        )];
        let (adb, log) = adb_with(tmp.path(), &rules);
        adb.push_bytes(S, "92fe6ff2.0", b"PEM\n", "/data/local/tmp/aemu-ca/")
            .await
            .expect("push");
        let args = argv(&log);
        assert_eq!(args[..5], ["-P", "5137", "-s", S, "push"]);
        assert_eq!(args.len(), 7, "{args:?}");
        let local = Path::new(&args[5]);
        assert_eq!(
            local.file_name().and_then(|n| n.to_str()),
            Some("92fe6ff2.0")
        );
        assert_eq!(args[6], "/data/local/tmp/aemu-ca/");
        let bin = tmp.path().join("adb");
        let content = std::fs::read(bin.with_extension("content")).expect("content");
        assert_eq!(content, b"PEM\n");
        let mode = std::fs::read_to_string(bin.with_extension("mode")).expect("mode");
        assert_eq!(mode.trim(), "drwx------");
        // The private folder is gone afterwards.
        assert!(!local.parent().expect("folder").exists());
    }

    #[tokio::test]
    async fn push_bytes_refuses_bad_names_and_removes_its_folder_on_failure() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for bad in ["", "a/b", "..", "x\ny", "\u{202e}x"] {
            assert!(matches!(
                adb.push_bytes(S, bad, b"x", "/data/local/tmp/").await,
                Err(AdbError::InvalidName)
            ));
        }
        assert!(argv(&log).is_empty());
        let rules = [AdbRule::ok("*\" push \"*", "").exit(1)];
        let (adb, log) = adb_with(tmp.path(), &rules);
        assert!(
            adb.push_bytes(S, "a.0", b"x", "/data/local/tmp/")
                .await
                .is_err()
        );
        let args = argv(&log);
        assert!(!Path::new(&args[5]).parent().expect("folder").exists());
    }

    #[tokio::test]
    async fn push_argv() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        adb.push(S, Path::new("/tmp/in file"), "/sdcard/Download/")
            .await
            .expect("push");
        assert_eq!(
            argv(&log),
            [
                "-P",
                "5137",
                "-s",
                S,
                "push",
                "/tmp/in file",
                "/sdcard/Download/"
            ]
        );
    }

    #[test]
    fn free_space_that_cannot_be_read_stops_the_transfer() {
        let limits = TransferLimits {
            max_bytes: 10,
            min_free: 100,
            idle: None,
        };
        let p = Path::new("/x");
        let unknown = |_: &Path| Err(std::io::Error::other("no volume"));
        let err = over_limits(p, 1, limits, &unknown).unwrap_err();
        assert!(matches!(err, AdbError::FreeSpaceUnknown), "{err:?}");
        assert!(over_limits(p, 1, limits, &|_: &Path| Ok(100)).is_ok());
        let low = over_limits(p, 1, limits, &|_: &Path| Ok(99)).unwrap_err();
        assert!(
            matches!(low, AdbError::DiskLow { min_free: 100 }),
            "{low:?}"
        );
    }

    #[tokio::test]
    async fn exec_out_is_stopped_when_the_disk_runs_low() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("head -c 1000 /dev/zero; sleep 30")],
        );
        let dest = tmp.path().join("o");
        let limits = TransferLimits {
            max_bytes: u64::MAX,
            min_free: u64::MAX,
            idle: None,
        };
        let started = std::time::Instant::now();
        let err = adb.exec_out_to_file(S, &["x"], &dest, limits).await;
        assert!(matches!(err, Err(AdbError::DiskLow { .. })), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn remote_path_validation() {
        let long = format!("/{}", "a".repeat(4096));
        for bad in ["", "sdcard", "-r", "/a\nb", "/a\0b", "/a\rb", long.as_str()] {
            assert!(matches!(
                validate_remote_path(bad),
                Err(AdbError::InvalidPath)
            ));
        }
        assert!(validate_remote_path("/sdcard/a b").is_ok());
        assert!(validate_remote_path(&format!("/{}", "a".repeat(4095))).is_ok());
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let p = Path::new("/tmp/x");
        assert!(matches!(
            adb.push(S, p, "").await,
            Err(AdbError::InvalidPath)
        ));
        assert!(matches!(
            adb.list_dir(S, &[], "/a\nb").await,
            Err(AdbError::InvalidPath)
        ));
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn list_dir_appends_slash_and_keeps_partial_output() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*'ls'*", LS_LA_SDCARD)
                .exit(1)
                .then("echo 'ls: /sdcard/x: Permission denied' >&2")],
        );
        let l = adb.list_dir(S, &[], "/sdcard").await.expect("partial");
        assert_eq!(l.entries.len(), 6);
        assert!(!l.truncated);
        assert!(ends(&argv(&log), &["'ls'", "'-labZ'", "'/sdcard/'"]));

        let tmp2 = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp2.path(),
            &[AdbRule::ok("*'ls'*", "")
                .exit(1)
                .then("echo 'ls: /data/: Permission denied' >&2")],
        );
        let err = adb.list_dir(S, &[], "/data/").await.expect_err("refused");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("Permission denied")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn find_recent_argv_and_range() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*'find'*", FIND_RECENT_LS)]);
        // Out of range, a relative or a control-character folder: refused
        // before adb runs.
        for (dir, minutes) in [
            ("/sdcard", 0),
            ("/sdcard", 10_081),
            ("sdcard", 5),
            ("/sd\ncard", 5),
        ] {
            assert!(
                adb.find_recent(S, &[], dir, minutes).await.is_err(),
                "{dir:?} {minutes}"
            );
        }
        assert!(argv(&log).is_empty());
        let l = adb.find_recent(S, &[], "/sdcard", 60).await.expect("ok");
        assert_eq!(l.entries.len(), 4);
        assert!(ends(
            &argv(&log),
            &[
                "'find'",
                "'/sdcard'",
                "'-type'",
                "'f'",
                "'-mmin'",
                "'-60'",
                "'-exec'",
                "'ls'",
                "'-labZ'",
                "'{}'",
                "'+'"
            ]
        ));
        // The limits themselves work, and a folder that looks like an option
        // stays one argument.
        adb.find_recent(S, &[], "/sdcard/-delete", 10_080)
            .await
            .expect("max");
        let a = argv(&log);
        assert!(a.iter().any(|x| x == "'/sdcard/-delete'"), "{a:?}");
        assert!(a.iter().any(|x| x == "'-10080'"), "{a:?}");
        adb.find_recent(S, &[], "/sdcard", 1).await.expect("min");
    }

    /// Like the secrets search, a recent-files search never starts in the
    /// root or the kernel's own trees.
    #[tokio::test]
    async fn find_recent_refuses_system_roots_before_adb() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*'find'*", FIND_RECENT_LS)]);
        for dir in [
            "/",
            "//",
            "/proc",
            "/proc/1",
            "/sys/",
            "/dev",
            "/sdcard/../proc",
        ] {
            let r = adb.find_recent(S, &[], dir, 5).await;
            assert!(matches!(r, Err(AdbError::ProtectedPath)), "{dir}: {r:?}");
        }
        assert!(argv(&log).is_empty());
        // Names that only start like a system tree are fine.
        adb.find_recent(S, &[], "/sdcard/proc", 5)
            .await
            .expect("ok");
        adb.find_recent(S, &[], "/devices", 5).await.expect("ok");
    }

    /// The device's error text reaches the user as plain text.
    #[tokio::test]
    async fn device_errors_are_plain_text() {
        let hostile = r"printf 'ls: \033[31mno\342\200\256pe\n' >&2";
        let plain = |err: AdbError| match err {
            AdbError::DeviceRefused { reason } => {
                assert!(
                    !reason.contains('\u{1b}') && !reason.contains('\u{202e}'),
                    "{reason:?}"
                );
                assert!(reason.contains("\u{241b}[31mnope"), "{reason:?}");
            }
            other => panic!("{other:?}"),
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*'ls'*", "").exit(1).then(hostile)],
        );
        plain(adb.list_dir(S, &[], "/sdcard").await.expect_err("refused"));
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*'find'*", "").exit(1).then(hostile)],
        );
        plain(
            adb.find_recent(S, &[], "/sdcard", 5)
                .await
                .expect_err("refused"),
        );
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*'sh'*", "").exit(1).then(hostile)],
        );
        plain(
            adb.fs_op(S, &[], FsOp::Delete("/sdcard/a".into()))
                .await
                .expect_err("refused"),
        );
    }

    #[tokio::test]
    async fn find_recent_says_when_the_output_hit_its_limit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cut = format!("{FIND_RECENT_LS}\n[output truncated]");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*'find'*", &cut)]);
        let l = adb.find_recent(S, &[], "/sdcard", 5).await.expect("ok");
        assert!(l.truncated);
        assert_eq!(l.entries.len(), 4);
    }

    #[tokio::test]
    async fn find_recent_uses_the_prefix_and_keeps_partial_output() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*'find'*", FIND_RECENT_LS)
                .exit(1)
                .then("echo 'find: /sdcard/x: Permission denied' >&2")],
        );
        let prefix = vec!["run-as".to_owned(), "com.x".to_owned()];
        let l = adb
            .find_recent(S, &prefix, "/data/data/com.x", 5)
            .await
            .expect("partial");
        assert_eq!(l.entries.len(), 4);
        let a = argv(&log);
        let at = a.iter().position(|x| x == "'run-as'").expect("run-as");
        assert_eq!(a[at + 1], "'com.x'");
        assert_eq!(a[at + 2], "'find'");
        // A prefix that isn't run-as <package> is refused.
        let bad = vec!["su".to_owned(), "0".to_owned()];
        assert!(adb.find_recent(S, &bad, "/sdcard", 5).await.is_err());

        let tmp2 = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp2.path(),
            &[AdbRule::ok("*'find'*", "")
                .exit(1)
                .then("echo 'find: /data: Permission denied' >&2")],
        );
        let err = adb
            .find_recent(S, &[], "/data", 5)
            .await
            .expect_err("refused");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("Permission denied")),
            "{err:?}"
        );
        // Nothing found and nothing wrong is an empty list.
        let tmp3 = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp3.path(), &[AdbRule::ok("*'find'*", "")]);
        let l = adb.find_recent(S, &[], "/sdcard", 5).await.expect("empty");
        assert!(l.entries.is_empty() && !l.truncated);
    }

    #[tokio::test]
    async fn grep_secrets_is_one_script_with_every_value_one_argument() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", "out")]);
        let args = vec!["-i".to_owned(), "-e".to_owned(), "a b;c".to_owned()];
        let prefix = vec!["run-as".to_owned(), "com.x".to_owned()];
        let out = adb
            .grep_secrets(S, &prefix, "/data/data/com.x/-r", &args, "abc123")
            .await
            .expect("ran");
        assert_eq!(out.bytes, b"out");
        let a = argv(&log);
        let at = a.iter().position(|x| x == "'run-as'").expect("run-as");
        assert_eq!(&a[at..at + 4], ["'run-as'", "'com.x'", "'sh'", "'-c'"]);
        // The log has one line per line of the script (it holds line breaks).
        let tail = a.len() - 6;
        let script = a[at + 4..tail].join("\n");
        assert!(script.contains("find \"$d\" -type f"), "{a:?}");
        assert!(!script.contains("find -P"), "{a:?}");
        assert!(script.contains("\\000%s\\000"), "{a:?}");
        assert!(script.contains("cd -P -- \"$d\""), "{a:?}");
        assert!(script.contains("command -v timeout"), "{a:?}");
        assert!(script.contains("grep -InEi"), "{a:?}");
        assert_eq!(
            &a[tail..],
            [
                "'sh'",
                "'/data/data/com.x/-r'",
                "'abc123'",
                "'-i'",
                "'-e'",
                "'a b;c'"
            ]
        );
    }

    /// Runs the search script for real on this computer's `sh`, `find` and
    /// `grep`; returns (output bytes, marker).
    #[cfg(unix)]
    fn run_search_script(dir: &Path, root: &str) -> Vec<u8> {
        let out = std::process::Command::new("sh")
            .args(["-c", GREP_SCRIPT, "sh", root, "MK", "-i", "-e"])
            .arg("password[:=][a-z0-9]{6,}")
            .arg("-e")
            .arg("token=[a-z0-9]{6,}")
            .current_dir(dir)
            .output()
            .expect("sh runs");
        out.stdout
    }

    #[cfg(unix)]
    #[test]
    fn the_search_script_frames_each_file_and_forged_names_stay_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let d = tmp.path();
        std::fs::write(d.join("plain.txt"), "x\npassword=abcdefgh\n").expect("write");
        std::fs::write(d.join("none.txt"), "nothing\n").expect("write");
        let forged = "a\nsecret.txt:1:password=abcdefgh";
        std::fs::write(d.join(forged), "token=zzzzzzzz\n").expect("write");
        let out = run_search_script(d, d.to_str().expect("utf8"));
        let text = String::from_utf8_lossy(&out).into_owned();
        let (framed, tail) = text.split_at(text.len() - 3);
        assert_eq!(tail, "MK0", "{text:?}");
        // A file with no hit has no frame; the others are NUL, path, NUL, rows.
        let frames: Vec<&str> = framed.split('\0').collect();
        // The first frame names the resolved folder, then one per file with a hit.
        let root = std::fs::canonicalize(d).expect("canonical");
        assert_eq!(frames.len(), 7, "{text:?}");
        assert!(frames[0].is_empty());
        assert_eq!(frames[1], root.to_str().expect("utf8"));
        assert!(frames[2].is_empty());
        assert!(!text.contains("none.txt"), "{text:?}");
        let by = |suffix: &str| {
            let i = frames
                .iter()
                .position(|f| f.ends_with(suffix))
                .expect(suffix);
            frames[i + 1]
        };
        assert_eq!(by("plain.txt"), "2:password=abcdefgh\n");
        // The name holds a newline and a colon, and stays one framed name.
        assert_eq!(by(forged), "1:token=zzzzzzzz\n");
    }

    #[cfg(unix)]
    #[test]
    fn the_search_script_refuses_system_roots_and_missing_folders() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for (root, status) in [
            ("/", format!("MK{GREP_STATUS_REFUSED}")),
            ("/dev", format!("MK{GREP_STATUS_REFUSED}")),
            ("/dev/../dev", format!("MK{GREP_STATUS_REFUSED}")),
            (
                "/no/such/folder/at/all",
                format!("MK{GREP_STATUS_NO_FOLDER}"),
            ),
        ] {
            let out = run_search_script(tmp.path(), root);
            assert_eq!(String::from_utf8_lossy(&out), status, "{root}");
        }
    }

    #[tokio::test]
    async fn grep_secrets_refuses_bad_input_before_adb() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let ok = vec!["-i".to_owned()];
        for (dir, marker) in [
            ("relative", "abc"),
            ("/sdcard\n", "abc"),
            ("/sdcard", ""),
            ("/sdcard", "a b"),
            ("/sdcard", "a';id;'"),
        ] {
            assert!(
                adb.grep_secrets(S, &[], dir, &ok, marker).await.is_err(),
                "{dir:?} {marker:?}"
            );
        }
        let bad = vec!["su".to_owned()];
        assert!(
            adb.grep_secrets(S, &bad, "/sdcard", &ok, "abc")
                .await
                .is_err()
        );
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn list_dir_asks_for_the_context_first() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*'ls'*", LS_LABZ_APPDATA)]);
        let l = adb.list_dir(S, &[], "/sdcard").await.expect("ok");
        assert!(ends(&argv(&log), &["'ls'", "'-labZ'", "'/sdcard/'"]));
        let db = l.entries.iter().find(|e| e.name == "notes.db").expect("db");
        assert_eq!(db.context.as_deref(), Some("u:object_r:app_data_file:s0"));
    }

    #[tokio::test]
    async fn list_dir_falls_back_when_z_is_unknown() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                AdbRule::ok("*\"'-labZ'\"*", "")
                    .exit(1)
                    .then("echo \"ls: Unknown option 'Z'\" >&2"),
                AdbRule::ok("*\"'-lab'\"*", LS_LA_SDCARD),
            ],
        );
        let l = adb.list_dir(S, &[], "/sdcard").await.expect("fallback");
        assert_eq!(l.entries.len(), 6);
        assert!(l.entries.iter().all(|e| e.context.is_none()));
        let a = argv(&log);
        assert!(ends(&a, &["'ls'", "'-lab'", "'/sdcard/'"]), "{a:?}");
        // The next listing on the same handle skips the failing try.
        adb.list_dir(S, &[], "/sdcard").await.expect("again");
        let z = argv(&log)
            .iter()
            .filter(|x| x.as_str() == "'-labZ'")
            .count();
        assert_eq!(z, 1, "{:?}", argv(&log));
    }

    #[tokio::test]
    async fn another_ls_failure_does_not_retry_without_z() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*'ls'*", "")
                .exit(1)
                .then("echo 'ls: /data/: Permission denied' >&2")],
        );
        let err = adb.list_dir(S, &[], "/data/").await.expect_err("refused");
        assert!(matches!(err, AdbError::DeviceRefused { .. }), "{err:?}");
        assert_eq!(argv(&log).iter().filter(|x| *x == "'ls'").count(), 1);
    }

    #[tokio::test]
    async fn list_dir_goes_through_the_prefix() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*'ls'*", LS_LABZ_APPDATA)]);
        let prefix = vec!["run-as".to_owned(), "com.x".to_owned()];
        adb.list_dir(S, &prefix, "/data/data/com.x")
            .await
            .expect("ok");
        assert!(ends(
            &argv(&log),
            &[
                "'run-as'",
                "'com.x'",
                "'ls'",
                "'-labZ'",
                "'/data/data/com.x/'"
            ]
        ));
        let bad = vec!["run-as".to_owned(), "x; reboot".to_owned()];
        assert!(adb.list_dir(S, &bad, "/data/data/x").await.is_err());
    }

    #[test]
    fn protected_paths_are_refused() {
        for p in [
            "/",
            "//",
            "",
            "/data",
            "/data/",
            "/data/data",
            "/data/data/",
            "/data/user/0",
            "/data/user",
            "/data/local/tmp",
            "/sdcard",
            "/sdcard/",
            "/storage",
            "/storage/emulated",
            "/storage/emulated/0",
            "/storage/self/primary",
            "/mnt/sdcard",
            "/system",
            "/system/bin/sh",
            "/vendor/lib",
            "/proc/1",
            "/data/data/com.x",
            "/data/user/0/com.x/",
            "/sdcard/..",
            "/sdcard/../data",
            "/sdcard/./",
            "/sdcard//",
            "/foo",
            "relative",
            "/mnt/user/0/emulated",
            "/data/system/packages.xml",
            "/data/misc/keystore",
            "/data/app/x",
            "/cache/x",
            "/persist/x",
            "/data/local/tmp",
            "/data/media/0",
            "/data/data/com.x",
            "/mnt/sdcard/Download",
        ] {
            assert!(protected_path(p), "{p:?} should be protected");
        }
        for p in [
            "/sdcard/Download/a.txt",
            "/sdcard/Download",
            "/data/data/com.x/files/a",
            "/data/user/0/com.x/files",
            "/data/local/tmp/a",
            "/storage/emulated/0/DCIM",
            "/sdcard/..hidden",
            "/sdcard/a b'; reboot ;'",
        ] {
            assert!(!protected_path(p), "{p:?} should be allowed");
        }
    }

    #[test]
    fn rename_rejects_separators_and_controls() {
        for bad in [
            "../x", "a/b", "a\nb", "a\rb", "a\0b", "a\tb", "a\u{1b}b", ".", "..", "",
        ] {
            assert!(!valid_entry_name(bad), "{bad:?}");
        }
        assert!(!valid_entry_name(&"a".repeat(256)));
        assert!(valid_entry_name(&"a".repeat(255)));
        for good in ["a b", "-rf", "x;y", "it's", "..x", "n\u{e5}me", ".hidden"] {
            assert!(valid_entry_name(good), "{good:?}");
        }
    }

    #[tokio::test]
    async fn protected_paths_never_reach_adb() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for p in ["/", "/data", "/sdcard", "/sdcard/..", "/system/bin"] {
            let err = adb
                .fs_op(S, &[], FsOp::Delete(p.into()))
                .await
                .expect_err(p);
            assert!(matches!(err, AdbError::ProtectedPath), "{p}: {err:?}");
        }
        let err = adb
            .fs_op(
                S,
                &[],
                FsOp::Rename {
                    from: "/sdcard".into(),
                    to: "/sdcard2".into(),
                },
            )
            .await
            .expect_err("rename of a protected path");
        assert!(matches!(err, AdbError::ProtectedPath), "{err:?}");
        for op in [
            FsOp::Rename {
                from: "/sdcard/a".into(),
                to: "/sdcard/../b".into(),
            },
            FsOp::Rename {
                from: "/sdcard/a".into(),
                to: "/sdcard/x/b".into(),
            },
            FsOp::Rename {
                from: "/sdcard/a".into(),
                to: "/sdcard/b\nc".into(),
            },
            FsOp::Mkdir("/sdcard/a\nb".into()),
            FsOp::Mkdir("/sdcard".into()),
            FsOp::Delete("sdcard/a".into()),
        ] {
            assert!(adb.fs_op(S, &[], op.clone()).await.is_err(), "{op:?}");
        }
        assert!(argv(&log).is_empty(), "{:?}", argv(&log));
    }

    /// The script's arguments of the last fs call: parent, name, op, new name.
    fn script_args(log: &Path) -> Vec<String> {
        let a = argv(log);
        let at = a.iter().rposition(|x| x == "'sh'").expect("sh run");
        a[at + 1..].to_vec()
    }

    #[tokio::test]
    async fn hostile_names_stay_one_argument() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let path = "/sdcard/a b'; reboot ;'";
        adb.fs_op(S, &[], FsOp::Delete(path.into()))
            .await
            .expect("deleted");
        assert_eq!(
            script_args(&log),
            ["'/sdcard'", "'a b'\\''; reboot ;'\\'''", "'delete'", "''"]
        );
        let a = argv(&log);
        assert!(a.iter().any(|x| x == "'-c'"));
        assert!(!a.iter().any(|x| x == "'rm'"), "no command is built here");
        adb.fs_op(
            S,
            &[],
            FsOp::Rename {
                from: "/sdcard/-rf".into(),
                to: "/sdcard/$(reboot) `id`".into(),
            },
        )
        .await
        .expect("renamed");
        assert_eq!(
            script_args(&log),
            ["'/sdcard'", "'-rf'", "'rename'", "'$(reboot) `id`'"]
        );
        adb.fs_op(S, &[], FsOp::Mkdir("/sdcard/-p; x".into()))
            .await
            .expect("made");
        assert_eq!(script_args(&log), ["'/sdcard'", "'-p; x'", "'mkdir'", "''"]);
    }

    #[tokio::test]
    async fn the_script_decides_by_its_exit_code() {
        for (code, want) in [
            (64, "name"),
            (66, "opened"),
            (67, "outside"),
            (68, "exists"),
            (1, "Read-only"),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (adb, _) = adb_with(
                tmp.path(),
                &[AdbRule::ok("*\"'sh' '-c'\"*", "")
                    .exit(code)
                    .then("echo 'rm: /sdcard/a: Read-only file system' >&2")],
            );
            let err = adb
                .fs_op(S, &[], FsOp::Delete("/sdcard/a".into()))
                .await
                .expect_err("refused");
            let ok = match (code, &err) {
                (64, AdbError::InvalidName) | (67, AdbError::ProtectedPath) => true,
                (66 | 68 | 1, AdbError::DeviceRefused { reason }) => {
                    reason.contains(want) || code == 68 && reason.contains("already")
                }
                _ => false,
            };
            assert!(ok, "{code} ({want}): {err:?}");
        }
    }

    #[tokio::test]
    async fn a_link_out_of_user_storage_is_refused_by_the_device_side_check() {
        // The script resolves the folder itself and answers 67 for any place
        // outside the user areas (a link to /data/system, to /, ...).
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*\"'sh' '-c'\"*", "").exit(67)]);
        for op in [
            FsOp::Delete("/sdcard/x/y".into()),
            FsOp::Mkdir("/sdcard/x/new".into()),
            FsOp::Rename {
                from: "/sdcard/x/a".into(),
                to: "/sdcard/x/b".into(),
            },
        ] {
            let err = adb.fs_op(S, &[], op).await.expect_err("outside");
            assert!(matches!(err, AdbError::ProtectedPath), "{err:?}");
        }
    }

    #[tokio::test]
    async fn the_script_goes_through_run_as_and_is_one_command() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let prefix = vec!["run-as".to_owned(), "com.x".to_owned()];
        adb.fs_op(S, &prefix, FsOp::Delete("/data/data/com.x/files/a/".into()))
            .await
            .expect("ok");
        let a = argv(&log);
        let at = a.iter().position(|x| x == "'run-as'").expect("run-as");
        assert_eq!(&a[at..at + 4], ["'run-as'", "'com.x'", "'sh'", "'-c'"]);
        assert_eq!(
            script_args(&log),
            ["'/data/data/com.x/files'", "'a'", "'delete'", "''"]
        );
        let bad = vec!["run-as".to_owned(), "x; reboot".to_owned()];
        assert!(
            adb.fs_op(S, &bad, FsOp::Delete("/data/data/com.x/a".into()))
                .await
                .is_err()
        );
        let odd = vec!["su".to_owned(), "0".to_owned()];
        assert!(
            adb.fs_op(S, &odd, FsOp::Delete("/sdcard/a".into()))
                .await
                .is_err()
        );
    }

    /// Runs the device-side script on this computer's `sh`, for the checks
    /// that happen before any file is touched.
    fn run_script(parent: &str, name: &str, op: &str, new: &str) -> Option<i32> {
        std::process::Command::new("sh")
            .args(["-c", FS_SCRIPT, "sh", parent, name, op, new])
            .output()
            .expect("sh")
            .status
            .code()
    }

    #[test]
    fn the_script_refuses_before_it_touches_anything() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_str().expect("utf8");
        // This computer's folders are not user storage.
        assert_eq!(run_script(dir, "x", "delete", ""), Some(67));
        assert_eq!(run_script("/tmp", "x", "mkdir", ""), Some(67));
        // A link to somewhere else is followed and judged by where it ends.
        let link = tmp.path().join("l");
        std::os::unix::fs::symlink("/", &link).expect("link");
        assert_eq!(
            run_script(link.to_str().expect("utf8"), "etc", "delete", ""),
            Some(67)
        );
        assert_eq!(run_script("/no/such/folder", "x", "delete", ""), Some(66));
        for bad in ["", ".", "..", "a/b"] {
            assert_eq!(
                run_script("/sdcard", bad, "delete", ""),
                Some(64),
                "{bad:?}"
            );
            assert_eq!(
                run_script("/sdcard", "a", "rename", bad),
                Some(64),
                "{bad:?}"
            );
        }
        // The area roots themselves are never a match.
        for parent in ["/storage/emulated", "/data/data", "/data/local", "/data"] {
            let code = run_script(parent, "0", "delete", "");
            assert!(matches!(code, Some(66 | 67)), "{parent}: {code:?}");
        }
        // It only ever acts on `./name` (no path is built from the parent).
        for line in FS_SCRIPT
            .lines()
            .filter(|l| l.contains("rm ") || l.contains("mv ") || l.contains("mkdir "))
        {
            assert!(!line.contains("\"$1\"") && !line.contains("\"$d"), "{line}");
        }
    }

    #[test]
    fn a_resolved_path_keeps_a_trailing_space() {
        assert_eq!(plain_answer("/sdcard/a \n").as_deref(), Some("/sdcard/a "));
        assert_eq!(plain_answer("/sdcard/a\r\n").as_deref(), Some("/sdcard/a"));
        assert_ne!(plain_answer("/sdcard/a \n"), plain_answer("/sdcard/a\n"));
        assert_eq!(plain_answer("/sdcard/a\n\n"), None);
        assert_eq!(plain_answer(" /sdcard\n"), None);
        assert_eq!(plain_answer("\n"), None);
    }

    #[tokio::test]
    async fn the_leaf_of_a_delete_keeps_the_safe_path_checks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let long = "a".repeat(256);
        for leaf in ["a\u{0}b", "a\x07b", "a\x1bb", long.as_str()] {
            let err = adb
                .fs_op(S, &[], FsOp::Delete(format!("/sdcard/{leaf}")))
                .await
                .expect_err(leaf);
            let expected = if leaf.contains('\0') {
                matches!(err, AdbError::InvalidPath)
            } else {
                matches!(err, AdbError::InvalidName)
            };
            assert!(expected, "{leaf:?}: {err:?}");
        }
        assert!(argv(&log).is_empty());
    }

    #[test]
    fn existing_names_with_invisible_characters_are_safe() {
        for name in ["a\u{202e}b", "a\u{200b}b", "x\u{890}y", "\u{feff}a"] {
            assert!(safe_existing_name(name), "{name:?}");
            assert!(!valid_entry_name(name), "{name:?}");
        }
        for bad in ["", ".", "..", "a/b", "a\x07b", "a\u{0}b"] {
            assert!(!safe_existing_name(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn delete_and_rename_accept_existing_names_with_zwj_and_zwnj() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _log) = adb_with(tmp.path(), &[]);
        for name in [
            "\u{646}\u{627}\u{645}\u{647}\u{200c}\u{647}\u{627}.txt",
            "\u{1f469}\u{200d}\u{1f4bb}.txt",
        ] {
            adb.fs_op(S, &[], FsOp::Delete(format!("/sdcard/{name}")))
                .await
                .expect("delete");
            adb.fs_op(
                S,
                &[],
                FsOp::Rename {
                    from: format!("/sdcard/{name}"),
                    to: "/sdcard/plain.txt".into(),
                },
            )
            .await
            .expect("rename from");
        }
        for to in ["x\u{202e}y", "x\u{200d}y", "x\u{200b}y"] {
            let err = adb
                .fs_op(
                    S,
                    &[],
                    FsOp::Rename {
                        from: "/sdcard/a".into(),
                        to: format!("/sdcard/{to}"),
                    },
                )
                .await
                .expect_err("new name is strict");
            assert!(matches!(err, AdbError::InvalidName), "{to:?}: {err:?}");
        }
        let err = adb
            .fs_op(S, &[], FsOp::Mkdir("/sdcard/a\u{202e}b".into()))
            .await
            .expect_err("mkdir name is strict");
        assert!(matches!(err, AdbError::InvalidName), "{err:?}");
    }

    fn resolves(parent: &str, to: &str) -> AdbRule {
        AdbRule::ok(
            &format!("*\"'readlink' '-f' '--' '{parent}'\"*"),
            &format!("{to}\n"),
        )
    }

    #[tokio::test]
    async fn resolve_item_gives_the_real_place() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[resolves("/sdcard/x", "/storage/emulated/0/Real")],
        );
        let r = adb.resolve_item(S, &[], "/sdcard/x/y").await.expect("ok");
        assert_eq!(r, "/storage/emulated/0/Real/y");
        assert!(same_place(
            "/sdcard/Download/a",
            "/storage/emulated/0/Download/a"
        ));
        assert!(same_place("/data/user/0/com.x/f", "/data/data/com.x/f"));
        assert!(!same_place("/sdcard/x/y", "/storage/emulated/0/Real/y"));
    }

    #[tokio::test]
    async fn rows_that_cannot_be_read_with_the_label_are_read_without_it() {
        // A device whose `-Z` puts the label first: every row is dropped.
        let reordered = "total 8\n\
drwxrwx--x u:object_r:app_data_file:s0 4 u0_a190 u0_a190 4096 2026-12-15 09:59 databases\n\
-rw-rw---- u:object_r:app_data_file:s0 1 u0_a190 u0_a190 8192 2026-12-15 10:02 notes.db\n";
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                AdbRule::ok("*\"'-labZ'\"*", reordered),
                AdbRule::ok("*\"'-lab'\"*", LS_LA_SDCARD),
            ],
        );
        let l = adb.list_dir(S, &[], "/sdcard").await.expect("ok");
        assert_eq!(l.entries.len(), 6);
        assert_eq!(l.hidden, 0);
        assert!(ends(&argv(&log), &["'ls'", "'-lab'", "'/sdcard/'"]));
        // Both forms unreadable (an old toolbox without the links column):
        // the rows are counted, not silently lost.
        let old = "-rw-r--r-- root root 1234 2024-01-01 10:00 f\n\
drwxr-xr-x root root 4096 2024-01-01 10:00 d\n\
-rw-r--r-- 1 root root 5 2024-01-01 10:00 ok\n";
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*'ls'*", old)]);
        let l = adb.list_dir(S, &[], "/sdcard").await.expect("ok");
        assert_eq!(l.entries.len(), 1);
        assert_eq!(l.hidden, 2);
        // `.`, `..` and the total line are not rows that were lost.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*'ls'*", LS_LABZ_APPDATA)]);
        let l = adb.list_dir(S, &[], "/sdcard").await.expect("ok");
        assert_eq!(l.hidden, 0);
    }

    #[test]
    fn invisible_format_characters_are_not_names() {
        for bad in [
            "a\u{202e}b",
            "a\u{200b}b",
            "\u{feff}a",
            "a\u{2066}b",
            "a\u{00ad}b",
            "a\u{e0020}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{34f}b",
        ] {
            assert!(!valid_entry_name(bad), "{bad:?}");
        }
        assert!(valid_entry_name("n\u{e5}me \u{1f600}"));
    }

    /// One rule for names and shown text: whatever a name may not hold is
    /// also dropped from shown device text.
    #[test]
    fn names_and_shown_text_share_one_invisible_set() {
        for c in (0..=0x10ffff_u32).filter_map(char::from_u32) {
            if c.is_control() || c == '/' {
                continue;
            }
            let shown = crate::sanitize_line(&format!("a{c}b"), true) == "ab";
            let refused = !valid_entry_name(&format!("a{c}b"));
            assert_eq!(shown, refused, "U+{:04X}", c as u32);
        }
    }

    #[tokio::test]
    async fn processes_ask_for_memory_and_cpu() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok(
                "*'PID,PPID,USER,S,RSS,%CPU,NAME'*",
                aemu_testkit::fixtures::PS_A_EXTENDED,
            )],
        );
        let list = adb.processes(S).await.expect("ok");
        assert_eq!(list.len(), 6);
        assert!(list.iter().all(|p| p.rss_kb.is_some()));
        assert!(ends(
            &argv(&log),
            &["'ps'", "'-A'", "'-o'", "'PID,PPID,USER,S,RSS,%CPU,NAME'"]
        ));
    }

    #[tokio::test]
    async fn unknown_field_falls_back_to_old_columns() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                AdbRule::ok("*'PID,PPID,USER,S,RSS,%CPU,NAME'*", "bad -o RSS\n").exit(1),
                AdbRule::ok("*'PID,PPID,USER,S,NAME'*", aemu_testkit::fixtures::PS_A),
            ],
        );
        let list = adb.processes(S).await.expect("the old columns");
        assert_eq!(list.len(), 6);
        assert!(
            list.iter()
                .all(|p| p.rss_kb.is_none() && p.cpu_tenths.is_none())
        );
        assert!(ends(
            &argv(&log),
            &["'ps'", "'-A'", "'-o'", "'PID,PPID,USER,S,NAME'"]
        ));
        // When the old columns fail too, the error comes back.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*", "").exit(1)]);
        assert!(adb.processes(S).await.is_err());
    }

    #[tokio::test]
    async fn list_dir_caps_entries() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut out = String::new();
        for n in 0..6000 {
            out.push_str(&format!("-rw-r--r-- 1 root root 1 2026-12-15 10:00 f{n}\n"));
        }
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*'ls'*", &out)]);
        let l = adb.list_dir(S, &[], "/sdcard/").await.expect("ok");
        assert_eq!(l.entries.len(), 5000);
        assert!(l.truncated);
    }

    #[tokio::test]
    async fn ensure_root_waits_and_verifies() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                AdbRule::ok("*\" root\"", "restarting adbd as root\n"),
                AdbRule::ok("*\"'id' '-u'\"*", "0\n"),
            ],
        );
        assert!(adb.ensure_root(S).await.expect("root"));
        let a = argv(&log);
        let pos = |w: &str| a.iter().position(|x| x == w).expect(w);
        assert!(pos("root") < pos("wait-for-device"));
        assert!(pos("wait-for-device") < pos("'id'"));
        assert_eq!(a.last().map(String::as_str), Some("'-u'"));
    }

    #[tokio::test]
    async fn ensure_root_rejects_non_root_adbd() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[
                AdbRule::ok("*\" root\"", "adbd is already running as root\n"),
                AdbRule::ok("*\"'id' '-u'\"*", "2000\n"),
            ],
        );
        assert!(matches!(
            adb.ensure_root(S).await,
            Err(AdbError::DeviceRefused { .. })
        ));
    }

    #[tokio::test]
    async fn ensure_root_on_production_build_stops_early() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok(
                "*\" root\"",
                "adbd cannot run as root in production builds\n",
            )
            .exit(1)],
        );
        assert!(!adb.ensure_root(S).await.expect("answer"));
        assert!(!argv(&log).iter().any(|a| a == "wait-for-device"));
    }

    #[tokio::test]
    async fn exec_out_to_file_streams_and_caps() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("head -c 3000000 /dev/zero")],
        );
        let dest = tmp.path().join("out.bin");
        let err = adb
            .exec_out_to_file(S, &["tar", "-c", "/data"], &dest, cap(1_000_000))
            .await
            .expect_err("too large");
        assert!(
            matches!(err, AdbError::TooLarge { limit: 1_000_000 }),
            "{err:?}"
        );
        assert!(!dest.exists());
        assert!(ends(&argv(&log), &["'tar'", "'-c'", "'/data'"]));

        let n = adb
            .exec_out_to_file(S, &["x"], &dest, cap(4_000_000))
            .await
            .expect("fits");
        assert_eq!(n, 3_000_000);
        assert_eq!(std::fs::metadata(&dest).expect("meta").len(), 3_000_000);

        // An existing destination is refused and left alone.
        let err = adb.exec_out_to_file(S, &["x"], &dest, cap(4_000_000)).await;
        assert!(matches!(err, Err(AdbError::Io(_))));
        assert!(dest.exists());
    }

    #[tokio::test]
    async fn exec_out_into_file_writes_the_file_it_is_given() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("head -c 3000 /dev/zero")],
        );
        let counter = std::sync::atomic::AtomicU64::new(0);
        // The caller made the file (owner-only, for example): it is kept as
        // it was made and filled.
        let dest = tmp.path().join("made.bin");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .expect("create");
        let n = adb
            .exec_out_into_file(S, &["x"], file, &dest, cap(4000), &counter)
            .await
            .expect("fits");
        assert_eq!(n, 3000);
        assert_eq!(std::fs::metadata(&dest).expect("meta").len(), 3000);
        // On a failure the file is removed.
        let dest = tmp.path().join("small.bin");
        let file = std::fs::File::create(&dest).expect("create");
        let err = adb
            .exec_out_into_file(S, &["x"], file, &dest, cap(1000), &counter)
            .await
            .expect_err("too large");
        assert!(matches!(err, AdbError::TooLarge { limit: 1000 }), "{err:?}");
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn nettable_script_reads_both_tables_and_cuts_at_the_cap() {
        use aemu_testkit::fixtures::{PM_LIST_PACKAGES_U, PROC_NET_TCP, PROC_NET_TCP6};
        let tmp = tempfile::tempdir().expect("tempdir");
        let out = format!("AEMU_TCP4\n{PROC_NET_TCP}AEMU_TCP6\n{PROC_NET_TCP6}AEMU_NET_END\n");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                AdbRule::ok("*\"cat /proc/net/tcp;\"*", &out),
                AdbRule::ok("*\"'pm' 'list' 'packages' '-U'\"*", PM_LIST_PACKAGES_U),
            ],
        );
        let text = adb.proc_net_tcp(S).await.expect("tables");
        assert_eq!(text, out);
        assert_eq!(crate::parse_guest_sockets(&text).len(), 5);
        let lines = argv(&log);
        assert!(
            ends(
                &lines,
                &[
                    "exec-out",
                    "'sh'",
                    "'-c'",
                    "'echo AEMU_TCP4; cat /proc/net/tcp; echo AEMU_TCP6; cat /proc/net/tcp6; echo AEMU_NET_END'"
                ]
            ),
            "{lines:?}"
        );
        let pkgs = adb.packages_with_uid(S).await.expect("packages");
        assert_eq!(pkgs.len(), 5);
        assert_eq!(pkgs[0], ("com.example.notes".to_owned(), 10190));

        // Error text (no marker) is an error, with its first line.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "sh: cat: Permission denied\n")],
        );
        let e = adb.proc_net_tcp(S).await.expect_err("no marker");
        assert!(
            matches!(&e, AdbError::DeviceRefused { reason } if reason.contains("Permission denied")),
            "{e:?}"
        );

        // A huge table is cut at NET_CAP, on a whole line.
        let tmp = tempfile::tempdir().expect("tempdir");
        let row = "   1: 0F02000A:C350 0202000A:A0B2 01 00000000:00000000 00:00000000 00000000 10190        0 54321 1";
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "AEMU_TCP4\n")
                .then(&format!("while :; do echo '{row}'; done"))],
        );
        let text = adb.proc_net_tcp(S).await.expect("cut, not an error");
        assert!(text.len() <= crate::NET_CAP);
        assert!(text.ends_with(&format!("{row}\n")));
        assert_eq!(crate::parse_guest_sockets(&text).len(), crate::MAX_NET_ROWS);
    }

    #[tokio::test]
    async fn exec_out_bytes_returns_output() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", "hello")]);
        let out = adb
            .exec_out_bytes(S, &["cat", "/x"], 1000, Duration::from_secs(10))
            .await
            .expect("output");
        assert_eq!(out.bytes, b"hello");
        assert!(!out.truncated);
        // One pre-quoted command line after `exec-out`: adb 37 quotes every
        // argument after the first again, never the first.
        assert_eq!(
            aemu_testkit::scripts::argv(&log),
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "exec-out",
                "'cat' '/x'"
            ]
        );
    }

    /// Arguments that would be code, or split, if they were not quoted.
    const TRICKY: [&str; 9] = [
        "a b;c",
        "it's",
        "'-c'",
        "$(touch pwned) `id` $HOME",
        "line1\nline2\n",
        "",
        "\"dq\" \\ end",
        "*",
        "x|y && z > /tmp/o",
    ];

    /// A fake adb whose device prints every word of its command NUL-ended.
    fn echoing_adb(tmp: &Path) -> (Adb, std::path::PathBuf) {
        let (bin, log) = aemu_testkit::scripts::fake_adb(
            tmp,
            r#"while [ $# -gt 0 ]; do s=$1; shift; case "$s" in shell|exec-out) break;; esac; done
printf '%s\000' "$@""#,
        );
        (Adb::new(bin, 5137, vec![]), log)
    }

    fn words(bytes: &[u8]) -> Vec<String> {
        let text = String::from_utf8_lossy(bytes);
        let mut w: Vec<String> = text.split('\0').map(str::to_owned).collect();
        assert_eq!(w.pop().as_deref(), Some(""), "NUL-ended: {text:?}");
        w
    }

    #[tokio::test]
    async fn device_arguments_survive_as_single_words() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = echoing_adb(tmp.path());
        let mut args = vec!["sh", "-c", "printf %s \"$1\"", "sh"];
        args.extend(TRICKY);
        let out = adb
            .exec_out_bytes(S, &args, 1 << 16, Duration::from_secs(10))
            .await
            .expect("output");
        assert_eq!(words(&out.bytes), args);
        let dest = tmp.path().join("words.bin");
        adb.exec_out_to_file(S, &args, &dest, cap(1 << 16))
            .await
            .expect("copy");
        assert_eq!(words(&std::fs::read(&dest).expect("read")), args);
        let r = adb.shell_exec(S, &args).await.expect("shell");
        assert_eq!(words(r.stdout.as_bytes()), args);
        // Each call is `-P <port> -s <serial> <service> <one line>`.
        let lines = argv(&log);
        let calls = lines.iter().filter(|l| *l == "-P").count();
        assert_eq!(calls, 3, "{lines:?}");
        assert!(!tmp.path().join("pwned").exists());
        assert!(!Path::new("pwned").exists());
    }

    #[tokio::test]
    async fn exec_out_bytes_truncates_at_the_cap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("head -c 10000 /dev/zero; sleep 30")],
        );
        let started = std::time::Instant::now();
        let out = adb
            .exec_out_bytes(S, &["x"], 100, Duration::from_secs(20))
            .await
            .expect("truncated, not an error");
        assert_eq!(out.bytes.len(), 100);
        assert!(out.truncated);
        assert!(started.elapsed() < Duration::from_millis(700));
    }

    #[tokio::test]
    async fn exec_out_bytes_times_out() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("sleep 30")],
        );
        let err = adb
            .exec_out_bytes(S, &["x"], 100, Duration::from_millis(200))
            .await;
        assert!(matches!(err, Err(AdbError::Timeout)), "{err:?}");
    }

    #[tokio::test]
    async fn exec_out_counts_the_bytes_it_writes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", &"x".repeat(5000))]);
        let counter = std::sync::atomic::AtomicU64::new(0);
        let dest = tmp.path().join("o");
        adb.exec_out_to_file_counted(S, &["x"], &dest, cap(1_000_000), &counter)
            .await
            .expect("copy");
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 5000);
    }

    #[tokio::test]
    async fn exec_out_failure_removes_dest() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", "partial").exit(1)]);
        let dest = tmp.path().join("o");
        let err = adb.exec_out_to_file(S, &["x"], &dest, cap(100)).await;
        assert!(matches!(err, Err(AdbError::Failed { .. })), "{err:?}");
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn exec_out_cancelled_mid_copy_removes_the_partial_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("head -c 3000000 /dev/zero; sleep 30")],
        );
        let dest = tmp.path().join("partial.bin");
        let task = {
            let dest = dest.clone();
            tokio::spawn(async move {
                adb.exec_out_to_file(S, &["x"], &dest, cap(100_000_000))
                    .await
            })
        };
        // Wait until the copy has started writing, then cancel it.
        for _ in 0..200 {
            if std::fs::metadata(&dest).is_ok_and(|m| m.len() > 0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(dest.exists(), "the copy never started");
        task.abort();
        assert!(task.await.expect_err("aborted").is_cancelled());
        assert!(!dest.exists(), "the partial file was left behind");
    }

    #[tokio::test]
    async fn exec_out_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*exec-out*", "").then("head -c 1000 /dev/zero")],
        );
        let dest = tmp.path().join("private.bin");
        adb.exec_out_to_file(S, &["x"], &dest, cap(1_000_000))
            .await
            .expect("fits");
        let mode = std::fs::metadata(&dest).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn is_tar_detects_real_tars() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(tmp.path().join("a.txt"), "hello").expect("write");
        let tar = tmp.path().join("a.tar");
        let status = std::process::Command::new("tar")
            .arg("-cf")
            .arg(&tar)
            .arg("-C")
            .arg(tmp.path())
            .arg("a.txt")
            .status()
            .expect("tar");
        assert!(status.success());
        assert!(is_tar(&tar));
        assert!(!is_tar(&tmp.path().join("a.txt")));
        assert!(!is_tar(&tmp.path().join("missing")));
    }

    #[test]
    fn first_line_is_capped_and_lossy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let p = tmp.path().join("f");
        std::fs::write(&p, "abc\r\nsecond").expect("write");
        assert_eq!(first_line(&p), "abc");
        std::fs::write(&p, "x".repeat(500)).expect("write");
        assert_eq!(first_line(&p).len(), 200);
        std::fs::write(&p, [0xffu8, b'a']).expect("write");
        assert_eq!(first_line(&p), "\u{fffd}a");
    }
}

#[cfg(all(test, unix))]
mod new_file_and_paste_tests {
    use super::*;
    use aemu_testkit::scripts::{AdbRule, argv_words as argv, scripted_adb};

    const S: &str = "emulator-5554";

    fn adb_with(tmp: &Path, rules: &[AdbRule]) -> (Adb, std::path::PathBuf) {
        let (bin, log) = scripted_adb(tmp, rules);
        (Adb::new(bin, 5137, vec![]), log)
    }

    /// The device calls in a log, each as its argv words.
    fn calls(log: &Path) -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = Vec::new();
        for w in argv(log) {
            if w == "-P" {
                out.push(Vec::new());
            }
            if let Some(last) = out.last_mut() {
                last.push(w);
            }
        }
        out
    }

    /// The script's arguments of one call (the words after its last `'sh'`).
    fn args_of(call: &[String]) -> Vec<String> {
        let at = call.iter().rposition(|x| x == "'sh'").expect("sh run");
        call[at + 1..].to_vec()
    }

    /// `script` with `root` (a real folder of this computer) counted as one
    /// more user area, so its checks can run here.
    fn with_area(script: &str, root: &Path) -> String {
        const AREA: &str = "/data/local/tmp/?*|";
        assert_eq!(script.matches(AREA).count(), 1, "one area list");
        script.replace(AREA, &format!("{}/?*|{AREA}", root.display()))
    }

    fn run(script: &str, args: &[&str]) -> (Option<i32>, String) {
        run_with(script, args, &[])
    }

    /// Stand-ins for `mv`, `cp` and `ls`, first on `PATH` in every script
    /// run here. Each resolves an argument `/proc/<pid>/fd/<n>/<rest>` the
    /// way Linux does (through the folder open on the script's fd `<n>`,
    /// whatever its path is now; macOS has no such links), and refuses one
    /// whose pid isn't the script's. With `AEMU_SWAP_ON` naming it, the
    /// command first swaps the folder `AEMU_SWAP_DIR` for a link to
    /// `AEMU_SWAP_TO` (a hostile app winning the race), then runs.
    const FD_SHIM: &str = r#"use strict; use Cwd qw(getcwd);
my $name = shift @ARGV;
if (($ENV{AEMU_SWAP_ON} // '') eq $name) {
  my $d = $ENV{AEMU_SWAP_DIR};
  if (-d $d && !-l $d) { rename($d, "$d.real") or die "swap: $!\n"; symlink($ENV{AEMU_SWAP_TO}, $d) or die "link: $!\n"; }
}
my $pp = getppid(); my @out;
for my $x (@ARGV) {
  my $y = $x;
  if ($y =~ m{\A/proc/(\d+)/fd/(\d+)/(.*)\z}s) {
    die "not the script's pid\n" unless $1 == $pp;
    my ($fd, $rest) = ($2, $3); my $here = getcwd();
    open(my $h, "<&=", $fd) or die "fd: $!\n"; chdir($h) or die "fchdir: $!\n";
    my $d = getcwd(); chdir($here) or die "back: $!\n"; $y = "$d/$rest";
  }
  push @out, $y;
}
exec("/bin/$name", @out) or die "exec: $!\n";
"#;

    /// The folder of the [`FD_SHIM`] stand-ins (made once).
    fn shim_dir() -> &'static Path {
        static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        DIR.get_or_init(|| {
            let dir = tempfile::tempdir().expect("shim dir");
            let shim = dir.path().join("fd-shim.pl");
            std::fs::write(&shim, FD_SHIM).expect("shim");
            for name in ["mv", "cp", "ls"] {
                let p = dir.path().join(name);
                std::fs::write(
                    &p,
                    format!(
                        "#!/bin/sh\nexec perl \"{}\" {name} \"$@\"\n",
                        shim.display()
                    ),
                )
                .expect("stand-in");
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("mode");
            }
            dir
        })
        .path()
    }

    fn run_with(script: &str, args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String) {
        let path = format!(
            "{}:{}",
            shim_dir().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .arg("sh")
            .args(args)
            .env("PATH", path)
            .envs(env.iter().copied())
            .output()
            .expect("sh");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// The item's folder, swapped for a link to a folder outside every user
    /// area between the check and the `mv` or `cp` (final review M-1): the
    /// item that was checked is what is pasted, and nothing outside the
    /// areas is moved, copied or removed.
    #[test]
    fn paste_source_swapped_for_a_link_after_the_check_reaches_only_the_checked_folder() {
        for (mode, cmd) in [("move", "mv"), ("copy", "cp")] {
            let (_t, root) = real_tmp();
            let (_o, outside) = real_tmp();
            let script = with_area(PASTE_SCRIPT, &root);
            let secret = outside.join("secret");
            std::fs::create_dir_all(&secret).expect("secret dir");
            std::fs::write(secret.join("f"), "secret").expect("secret");
            let sub = root.join("app/sub");
            std::fs::create_dir_all(&sub).expect("dir");
            std::fs::write(sub.join("f"), "mine").expect("item");
            let dst = root.join("dst");
            std::fs::create_dir_all(&dst).expect("dst");
            let env = [
                ("AEMU_SWAP_ON", cmd),
                ("AEMU_SWAP_DIR", s(&sub)),
                ("AEMU_SWAP_TO", s(&secret)),
            ];
            let (code, _) = run_with(&script, &[s(&sub), "f", s(&dst), mode, "0"], &env);
            assert!(
                std::fs::symlink_metadata(&sub)
                    .expect("swapped")
                    .file_type()
                    .is_symlink(),
                "{mode}: the swap ran"
            );
            assert_eq!(
                std::fs::read_to_string(secret.join("f")).expect("secret kept"),
                "secret",
                "{mode}"
            );
            assert_eq!(code, Some(0), "{mode}");
            assert_eq!(
                std::fs::read_to_string(dst.join("f")).expect("pasted"),
                "mine",
                "{mode}: the checked item was pasted"
            );
        }
        // The folder is held right after its check, and the item is never
        // reached again by the path string.
        let pin = PASTE_SCRIPT.find("exec 4< .").expect("pin");
        let checked = PASTE_SCRIPT.find(r#"area "$s/$2""#).expect("check");
        let dest = PASTE_SCRIPT.find(r#"cd -P -- "$3""#).expect("dest");
        assert!(checked < pin && pin < dest);
        assert!(!PASTE_SCRIPT.contains(r#"mv -- "$s/$2""#));
        assert!(!PASTE_SCRIPT.contains(r#"cp -a -- "$s/$2""#));
        assert!(PASTE_SCRIPT.contains(r#"mv -- "$p/$2" "./$2""#));
        assert!(PASTE_SCRIPT.contains(r#"cp -a -- "$p/$2" "./$2""#));
    }

    /// Where the held folder can't be reached (no `/proc`), the paste stops
    /// with 66 before a replace removes anything.
    #[test]
    fn paste_without_the_held_folder_removes_nothing() {
        let (_t, root) = real_tmp();
        let script = with_area(PASTE_SCRIPT, &root);
        std::fs::create_dir_all(root.join("src")).expect("dir");
        std::fs::write(root.join("src/f"), "new").expect("file");
        std::fs::create_dir_all(root.join("dst")).expect("dir");
        std::fs::write(root.join("dst/f"), "old").expect("old");
        let plain_path = std::env::var("PATH").unwrap_or_default();
        let (src, dst) = (root.join("src"), root.join("dst"));
        let (code, _) = run_with(
            &script,
            &[s(&src), "f", s(&dst), "move", "1"],
            &[("PATH", plain_path.as_str())],
        );
        if Path::new("/proc/self/fd").is_dir() {
            return; // Linux: the real descriptor works.
        }
        assert_eq!(code, Some(66));
        assert_eq!(
            std::fs::read_to_string(root.join("dst/f")).expect("kept"),
            "old"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("src/f")).expect("kept"),
            "new"
        );
    }

    /// A temporary folder by its real path (`pwd -P` answers that one).
    fn real_tmp() -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real = tmp.path().canonicalize().expect("real path");
        (tmp, real)
    }

    fn s(p: &Path) -> &str {
        p.to_str().expect("utf8")
    }

    fn paste(items: &[&str], dest: &str, mode: PasteMode, replace: &[&str]) -> FsOp {
        FsOp::Paste {
            items: items.iter().map(|i| (*i).to_owned()).collect(),
            dest: dest.to_owned(),
            mode,
            replace: replace.iter().map(|n| (*n).to_owned()).collect(),
        }
    }

    /// The last part of a path: its name.
    fn name_of(path: &str) -> &str {
        path.rsplit('/').next().unwrap_or(path)
    }

    /// The shell user's prefix (shared storage on Research devices) is
    /// accepted by every file change and Paste, and the script runs behind
    /// it as one command; look-alikes are refused before the device is
    /// asked. A failed drop (the guard's 125) is a refusal that says
    /// nothing was changed, and nothing is tried again without it.
    #[tokio::test]
    async fn file_changes_take_the_shell_user_prefix_and_refuse_look_alikes() {
        let user = shell_user_prefix();
        assert_eq!(
            user,
            [
                "su",
                "2000",
                "sh",
                "-c",
                SHELL_USER_GUARD,
                "aemu-shell-user"
            ]
        );
        let quoted: Vec<String> = user.iter().map(|w| format!("'{w}'")).collect();
        let ops = [
            FsOp::Delete("/sdcard/a".into()),
            FsOp::Mkdir("/sdcard/d".into()),
            FsOp::NewFile("/sdcard/n.txt".into()),
            FsOp::Rename {
                from: "/sdcard/a".into(),
                to: "/sdcard/b".into(),
            },
            paste(
                &["/sdcard/Download/a"],
                "/sdcard/Music",
                PasteMode::Copy,
                &[],
            ),
        ];
        for op in ops {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (adb, log) = adb_with(tmp.path(), &[]);
            adb.fs_op(S, &user, op.clone()).await.expect("ran");
            let c = calls(&log);
            assert_eq!(c.len(), 1, "{op:?}: {c:?}");
            let at = c[0].iter().position(|w| w == "'su'").expect("su");
            assert_eq!(&c[0][at..at + 6], quoted.as_slice(), "{op:?}");
            assert_eq!(&c[0][at + 6..at + 8], ["'sh'", "'-c'"], "{op:?}");
        }
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let items = vec!["/sdcard/Download/a".to_owned()];
        adb.paste_conflicts(S, &user, &items, "/sdcard/Music")
            .await
            .expect("ran");
        assert!(calls(&log)[0].contains(&"'su'".to_owned()));
        // Look-alikes: another uid, another guard, a cut prefix.
        let mut other_uid = user.clone();
        other_uid[1] = "0".into();
        let mut other_guard = user.clone();
        other_guard[4] = "exec \"$@\"".into();
        let cut = user[..4].to_vec();
        for bad in [other_uid, other_guard, cut] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (adb, log) = adb_with(tmp.path(), &[]);
            let e = adb
                .fs_op(S, &bad, FsOp::Delete("/sdcard/a".into()))
                .await
                .expect_err("refused");
            assert!(matches!(e, AdbError::InvalidPackage), "{e:?}");
            assert!(calls(&log).is_empty(), "nothing ran: {bad:?}");
        }
        // The drop failed: refused, said so, and only the one call.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*\"'su' '2000'\"*", "").exit(125)],
        );
        let e = adb
            .fs_op(S, &user, FsOp::Delete("/sdcard/a".into()))
            .await
            .expect_err("refused");
        assert!(
            matches!(&e, AdbError::DeviceRefused { reason } if reason.contains("shell user") && reason.contains("nothing was changed")),
            "{e:?}"
        );
        assert_eq!(calls(&log).len(), 1);
    }

    #[tokio::test]
    async fn new_file_refuses_existing_name() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*\"'sh' '-c'\"*", "").exit(68)]);
        let err = adb
            .fs_op(S, &[], FsOp::NewFile("/sdcard/Download/n.txt".into()))
            .await
            .expect_err("exists");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("already exists")),
            "{err:?}"
        );
        let c = calls(&log);
        assert_eq!(
            args_of(&c[0]),
            ["'/sdcard/Download'", "'n.txt'", "'newfile'", "''"]
        );
        // The script itself: an existing name (a file, a dangling link) is
        // left alone with 68, a new one is made empty.
        let (_t, root) = real_tmp();
        let script = with_area(FS_SCRIPT, &root);
        std::fs::write(root.join("old"), "keep").expect("write");
        std::os::unix::fs::symlink(root.join("nowhere"), root.join("link")).expect("link");
        assert_eq!(run(&script, &[s(&root), "old", "newfile", ""]).0, Some(68));
        assert_eq!(
            std::fs::read_to_string(root.join("old")).expect("old"),
            "keep"
        );
        assert_eq!(run(&script, &[s(&root), "link", "newfile", ""]).0, Some(68));
        assert!(!root.join("nowhere").exists());
        assert_eq!(
            run(&script, &[s(&root), "-n e w", "newfile", ""]).0,
            Some(0)
        );
        assert_eq!(std::fs::read(root.join("-n e w")).expect("made"), b"");
    }

    #[tokio::test]
    async fn new_file_outside_user_area_is_protected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for p in ["/system/x", "/sdcard", "/data/local/tmp", "/sdcard/../x"] {
            let err = adb
                .fs_op(S, &[], FsOp::NewFile(p.into()))
                .await
                .expect_err(p);
            assert!(matches!(err, AdbError::ProtectedPath), "{p}: {err:?}");
        }
        for name in ["a\u{7}b", "a\u{202e}b"] {
            let err = adb
                .fs_op(S, &[], FsOp::NewFile(format!("/sdcard/{name}")))
                .await
                .expect_err(name);
            assert!(matches!(err, AdbError::InvalidName), "{name:?}: {err:?}");
        }
        assert!(argv(&log).is_empty(), "{:?}", argv(&log));
        // A link out of user storage is caught by the device-side check.
        let (_t, root) = real_tmp();
        assert_eq!(run(FS_SCRIPT, &[s(&root), "x", "newfile", ""]).0, Some(67));
        assert!(!root.join("x").exists());
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*\"'sh' '-c'\"*", "").exit(67)]);
        let err = adb
            .fs_op(S, &[], FsOp::NewFile("/sdcard/l/x".into()))
            .await
            .expect_err("outside");
        assert!(matches!(err, AdbError::ProtectedPath), "{err:?}");
    }

    #[tokio::test]
    async fn paste_names_are_one_argument() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        adb.fs_op(
            S,
            &[],
            paste(
                &["/sdcard/a/-rf", "/sdcard/a/a b", "/sdcard/a/x;reboot"],
                "/sdcard/b/",
                PasteMode::Copy,
                &[],
            ),
        )
        .await
        .expect("pasted");
        let c = calls(&log);
        assert_eq!(c.len(), 3, "one script per item");
        for (call, name) in c.iter().zip(["'-rf'", "'a b'", "'x;reboot'"]) {
            assert_eq!(
                args_of(call),
                ["'/sdcard/a'", name, "'/sdcard/b'", "'copy'", "'0'"]
            );
            assert!(!call.iter().any(|w| w == "'cp'" || w == "'mv'"));
        }
        let prefix = vec!["run-as".to_owned(), "com.x".to_owned()];
        adb.fs_op(
            S,
            &prefix,
            paste(
                &["/data/data/com.x/files/it's"],
                "/data/data/com.x/cache",
                PasteMode::Move,
                &["it's"],
            ),
        )
        .await
        .expect("moved");
        let c = calls(&log);
        let last = c.last().expect("call");
        let at = last.iter().position(|x| x == "'run-as'").expect("run-as");
        assert_eq!(&last[at..at + 4], ["'run-as'", "'com.x'", "'sh'", "'-c'"]);
        assert_eq!(
            args_of(last),
            [
                "'/data/data/com.x/files'",
                "'it'\\''s'",
                "'/data/data/com.x/cache'",
                "'move'",
                "'1'"
            ]
        );
    }

    #[tokio::test]
    async fn paste_into_itself_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for (item, dest) in [
            ("/sdcard/a", "/sdcard/a"),
            ("/sdcard/a", "/sdcard/a/b"),
            ("/sdcard/a", "/storage/emulated/0/a/b/c"),
            // Replacing `/sdcard/a/x` would delete the item's own folder.
            ("/sdcard/a/x/x", "/sdcard/a"),
        ] {
            let err = adb
                .fs_op(
                    S,
                    &[],
                    paste(&[item], dest, PasteMode::Move, &[name_of(item)]),
                )
                .await
                .expect_err(dest);
            assert!(
                matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("into itself")),
                "{item} -> {dest}: {err:?}"
            );
        }
        assert!(argv(&log).is_empty());
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*\"'sh' '-c'\"*", "").exit(69)]);
        let err = adb
            .fs_op(
                S,
                &[],
                paste(&["/sdcard/l/a"], "/sdcard/m", PasteMode::Copy, &[]),
            )
            .await
            .expect_err("69");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("into itself")),
            "{err:?}"
        );
        // The script: into the item, below it through a link, or over a
        // folder the item is in.
        let (_t, root) = real_tmp();
        let script = with_area(PASTE_SCRIPT, &root);
        std::fs::create_dir_all(root.join("a/sub")).expect("dirs");
        std::os::unix::fs::symlink(root.join("a/sub"), root.join("l")).expect("link");
        let r = s(&root);
        let a = root.join("a");
        let sub = root.join("a/sub");
        assert_eq!(run(&script, &[r, "a", s(&a), "copy", "0"]).0, Some(69));
        assert_eq!(run(&script, &[r, "a", s(&sub), "move", "1"]).0, Some(69));
        assert_eq!(
            run(&script, &[r, "a", s(&root.join("l")), "copy", "0"]).0,
            Some(69)
        );
        std::fs::create_dir_all(root.join("x/x")).expect("dirs");
        std::fs::write(root.join("x/x/x"), "f").expect("file");
        let xx = root.join("x/x");
        let x = root.join("x");
        assert_eq!(run(&script, &[s(&xx), "x", s(&x), "move", "1"]).0, Some(69));
        assert_eq!(
            std::fs::read_to_string(root.join("x/x/x")).expect("kept"),
            "f"
        );
        assert!(sub.is_dir());
    }

    #[tokio::test]
    async fn paste_same_folder_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for dest in ["/sdcard/a", "/sdcard/a/", "/storage/emulated/0/a"] {
            let err = adb
                .fs_op(
                    S,
                    &[],
                    paste(&["/sdcard/a/x"], dest, PasteMode::Copy, &["x"]),
                )
                .await
                .expect_err(dest);
            assert!(
                matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("another folder")),
                "{dest}: {err:?}"
            );
        }
        assert!(argv(&log).is_empty());
        // Reached through a link, the script finds the same folder.
        let (_t, root) = real_tmp();
        let script = with_area(PASTE_SCRIPT, &root);
        std::fs::create_dir_all(root.join("a")).expect("dir");
        std::fs::write(root.join("a/x"), "x").expect("file");
        std::os::unix::fs::symlink(root.join("a"), root.join("l")).expect("link");
        let a = root.join("a");
        let l = root.join("l");
        assert_eq!(run(&script, &[s(&a), "x", s(&l), "copy", "1"]).0, Some(69));
        assert_eq!(
            std::fs::read_to_string(root.join("a/x")).expect("kept"),
            "x"
        );
        // Outside every user area: 67 before anything is touched.
        assert_eq!(
            run(PASTE_SCRIPT, &[s(&a), "x", s(&root), "copy", "1"]).0,
            Some(67)
        );
    }

    #[tokio::test]
    async fn paste_replace_removes_then_copies() {
        let (_t, root) = real_tmp();
        let script = with_area(PASTE_SCRIPT, &root);
        std::fs::create_dir_all(root.join("src")).expect("dir");
        std::fs::write(root.join("src/f"), "new").expect("file");
        std::fs::create_dir_all(root.join("dst/f")).expect("old folder");
        std::fs::write(root.join("dst/f/old"), "old").expect("old");
        let src = root.join("src");
        let dst = root.join("dst");
        // No replace: 68, nothing changed.
        assert_eq!(
            run(&script, &[s(&src), "f", s(&dst), "copy", "0"]).0,
            Some(68)
        );
        assert!(root.join("dst/f/old").exists());
        // Replace: the old folder is removed, then the file copied.
        assert_eq!(
            run(&script, &[s(&src), "f", s(&dst), "copy", "1"]).0,
            Some(0)
        );
        assert_eq!(
            std::fs::read_to_string(root.join("dst/f")).expect("copied"),
            "new"
        );
        assert!(root.join("src/f").exists(), "a copy keeps the source");
        // Move with replace: the source goes.
        std::fs::write(root.join("src/f"), "newer").expect("file");
        assert_eq!(
            run(&script, &[s(&src), "f", s(&dst), "move", "1"]).0,
            Some(0)
        );
        assert_eq!(
            std::fs::read_to_string(root.join("dst/f")).expect("moved"),
            "newer"
        );
        assert!(!root.join("src/f").exists());
        // A folder is copied whole, a missing item fails with 72.
        std::fs::create_dir_all(root.join("src/d/e")).expect("dirs");
        std::fs::write(root.join("src/d/e/g"), "g").expect("file");
        assert_eq!(
            run(&script, &[s(&src), "d", s(&dst), "copy", "0"]).0,
            Some(0)
        );
        assert_eq!(
            std::fs::read_to_string(root.join("dst/d/e/g")).expect("g"),
            "g"
        );
        assert_eq!(
            run(&script, &[s(&src), "gone", s(&dst), "copy", "0"]).0,
            Some(72)
        );
        for bad in [
            &[s(&src), "", s(&dst), "copy", "0"][..],
            &[s(&src), "a/b", s(&dst), "copy", "0"],
            &[s(&src), "..", s(&dst), "copy", "0"],
            &[s(&src), "f", s(&dst), "link", "0"],
            &[s(&src), "f", s(&dst), "copy", "2"],
        ] {
            assert_eq!(run(&script, bad).0, Some(64), "{bad:?}");
        }
        let none = root.join("none");
        assert_eq!(
            run(&script, &[s(&none), "f", s(&dst), "copy", "0"]).0,
            Some(66)
        );
        // The Rust side maps each answer.
        for (code, check) in [
            (64, "name"),
            (66, "opened"),
            (67, "protected"),
            (68, "exists"),
            (72, "failed"),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (adb, _) = adb_with(
                tmp.path(),
                &[AdbRule::ok("*\"'sh' '-c'\"*", "")
                    .exit(code)
                    .then("echo 'cp: No space left on device' >&2")],
            );
            let err = adb
                .fs_op(
                    S,
                    &[],
                    paste(&["/sdcard/a/f"], "/sdcard/b", PasteMode::Copy, &[]),
                )
                .await
                .expect_err("refused");
            let ok = match (code, &err) {
                (64, AdbError::InvalidName) | (67, AdbError::ProtectedPath) => true,
                (66 | 68, AdbError::DeviceRefused { reason }) => {
                    reason.contains(check) || reason.contains("already")
                }
                (72, AdbError::DeviceRefused { reason }) => reason.contains("No space left"),
                _ => false,
            };
            assert!(ok, "{code}: {err:?}");
        }
    }

    #[tokio::test]
    async fn paste_stops_at_the_first_failure() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*\"'sh' '-c'\"*\"'b' '/sdcard/d'\"*", "").exit(68)],
        );
        let err = adb
            .fs_op(
                S,
                &[],
                paste(
                    &["/sdcard/s/a", "/sdcard/s/b", "/sdcard/s/c"],
                    "/sdcard/d",
                    PasteMode::Copy,
                    &[],
                ),
            )
            .await
            .expect_err("b exists");
        assert!(matches!(err, AdbError::DeviceRefused { .. }), "{err:?}");
        assert_eq!(calls(&log).len(), 2);
    }

    /// Each call's replace argument (`$5`), in order.
    fn replace_args(log: &Path) -> Vec<String> {
        calls(log)
            .iter()
            .map(|c| args_of(c).last().expect("arg").clone())
            .collect()
    }

    #[tokio::test]
    async fn paste_replaces_only_confirmed_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        // Confirmed names are compared ignoring case (shared storage does).
        adb.fs_op(
            S,
            &[],
            paste(
                &[
                    "/sdcard/s/notes.txt",
                    "/sdcard/s/photos",
                    "/sdcard/s/Ärende",
                ],
                "/sdcard/d",
                PasteMode::Copy,
                &["NOTES.TXT", "ärende"],
            ),
        )
        .await
        .expect("pasted");
        assert_eq!(replace_args(&log), ["'1'", "'0'", "'1'"]);
        // Nothing confirmed: no item may replace anything.
        adb.fs_op(
            S,
            &[],
            paste(
                &["/sdcard/s/notes.txt", "/sdcard/s/photos"],
                "/sdcard/e",
                PasteMode::Move,
                &[],
            ),
        )
        .await
        .expect("pasted");
        assert_eq!(replace_args(&log)[3..], ["'0'", "'0'"]);
    }

    #[tokio::test]
    async fn name_appearing_after_plan_is_not_replaced() {
        // The plan showed only `notes.txt`; `photos` appeared in the
        // destination before the paste ran. The paste stops at `photos`
        // with the in-band "already exists" refusal and removes nothing.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*\"'sh' '-c'\"*\"'photos' '/sdcard/d'\"*", "").exit(68)],
        );
        let stop = adb
            .paste_items(
                S,
                &[],
                &[
                    "/sdcard/s/notes.txt".to_owned(),
                    "/sdcard/s/photos".to_owned(),
                ],
                "/sdcard/d",
                PasteMode::Copy,
                &["notes.txt".to_owned()],
            )
            .await
            .expect_err("photos exists");
        assert_eq!(stop.done, 1);
        assert_eq!(stop.item.as_deref(), Some("/sdcard/s/photos"));
        assert!(
            matches!(&stop.error, AdbError::DeviceRefused { reason } if reason.contains("already exists")),
            "{:?}",
            stop.error
        );
        let flags = replace_args(&log);
        assert_eq!(flags, ["'1'", "'0'"]);
        // The same arguments on a real folder: the confirmed name is
        // replaced, the late one is refused with 68 and left whole.
        let (_t, root) = real_tmp();
        let script = with_area(PASTE_SCRIPT, &root);
        std::fs::create_dir_all(root.join("s/photos")).expect("dir");
        std::fs::write(root.join("s/notes.txt"), "new").expect("file");
        std::fs::write(root.join("s/photos/p"), "p").expect("file");
        std::fs::create_dir_all(root.join("d/photos")).expect("late folder");
        std::fs::write(root.join("d/notes.txt"), "old").expect("old");
        std::fs::write(root.join("d/photos/keep"), "keep").expect("keep");
        let (src, dst) = (root.join("s"), root.join("d"));
        let flag = |i: usize| flags[i].trim_matches('\'').to_owned();
        assert_eq!(
            run(&script, &[s(&src), "notes.txt", s(&dst), "copy", &flag(0)]).0,
            Some(0)
        );
        assert_eq!(
            std::fs::read_to_string(root.join("d/notes.txt")).expect("copied"),
            "new"
        );
        assert_eq!(
            run(&script, &[s(&src), "photos", s(&dst), "copy", &flag(1)]).0,
            Some(68)
        );
        assert_eq!(
            std::fs::read_to_string(root.join("d/photos/keep")).expect("kept"),
            "keep"
        );
        assert!(!root.join("d/photos/p").exists(), "nothing copied over it");
    }

    #[tokio::test]
    async fn paste_conflicts_lists_existing_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // The device answers with one name it wasn't asked about (dropped)
        // and a last one without its NUL (cut: dropped).
        let (adb, log) = adb_with(
            tmp.path(),
            &[AdbRule::ok("*\"'sh' '-c'\"*", "b\0x;reboot\0evil\0half")],
        );
        let items: Vec<String> = [
            "/sdcard/s/a",
            "/sdcard/s/b",
            "/sdcard/s/x;reboot",
            "/sdcard/s/half",
        ]
        .iter()
        .map(|i| (*i).to_owned())
        .collect();
        let got = adb
            .paste_conflicts(S, &[], &items, "/sdcard/d")
            .await
            .expect("asked");
        assert_eq!(got, ["b", "x;reboot"]);
        let c = calls(&log);
        assert_eq!(c.len(), 1, "one script");
        assert_eq!(
            args_of(&c[0]),
            ["'/sdcard/d'", "'a'", "'b'", "'x;reboot'", "'half'"]
        );
        // The script itself, on this computer.
        let (_t, root) = real_tmp();
        let script = with_area(PASTE_CONFLICTS_SCRIPT, &root);
        std::fs::write(root.join("b"), "").expect("file");
        std::fs::create_dir(root.join("a b")).expect("dir");
        std::os::unix::fs::symlink(root.join("nowhere"), root.join("l")).expect("link");
        let (code, out) = run(&script, &[s(&root), "a b", "b", "c", "l"]);
        assert_eq!(code, Some(0));
        assert_eq!(out, "a b\0b\0l\0");
        assert_eq!(run(PASTE_CONFLICTS_SCRIPT, &[s(&root), "b"]).0, Some(67));
        let none = root.join("none");
        assert_eq!(run(&script, &[s(&none), "b"]).0, Some(66));
        assert_eq!(run(&script, &[s(&root), "a/b"]).0, Some(64));
        // Nothing to ask: no call.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        assert!(
            adb.paste_conflicts(S, &[], &[], "/sdcard/d")
                .await
                .expect("none")
                .is_empty()
        );
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn paste_control_char_name_refused_before_sending() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for item in [
            "/sdcard/a/x\u{7}y",
            "/sdcard/a/x\u{1b}y",
            "/sdcard/a/x\ny",
            "/sdcard/a/x\ry",
        ] {
            let err = adb
                .fs_op(
                    S,
                    &[],
                    paste(&["/sdcard/a/ok", item], "/sdcard/b", PasteMode::Copy, &[]),
                )
                .await
                .expect_err(item);
            assert!(
                matches!(err, AdbError::InvalidName | AdbError::InvalidPath),
                "{item:?}: {err:?}"
            );
            let err = adb
                .paste_conflicts(S, &[], &[item.to_owned()], "/sdcard/b")
                .await
                .expect_err(item);
            assert!(
                matches!(err, AdbError::InvalidName | AdbError::InvalidPath),
                "{item:?}: {err:?}"
            );
        }
        for dest in ["/sdcard/b\nc", "/system", "/sdcard/../x", "sdcard/b"] {
            assert!(
                adb.fs_op(S, &[], paste(&["/sdcard/a/ok"], dest, PasteMode::Copy, &[]))
                    .await
                    .is_err(),
                "{dest:?}"
            );
            assert!(
                adb.paste_conflicts(S, &[], &["/sdcard/a/ok".to_owned()], dest)
                    .await
                    .is_err(),
                "{dest:?}"
            );
        }
        let bad = vec!["run-as".to_owned(), "x; reboot".to_owned()];
        assert!(
            adb.fs_op(
                S,
                &bad,
                paste(&["/sdcard/a/ok"], "/sdcard/b", PasteMode::Copy, &[])
            )
            .await
            .is_err()
        );
        let many: Vec<String> = (0..=MAX_ITEMS).map(|i| format!("/sdcard/a/{i}")).collect();
        assert!(
            adb.paste_conflicts(S, &[], &many, "/sdcard/b")
                .await
                .is_err()
        );
        assert!(
            adb.fs_op(
                S,
                &[],
                FsOp::Paste {
                    items: many,
                    dest: "/sdcard/b".into(),
                    mode: PasteMode::Copy,
                    replace: Vec::new(),
                }
            )
            .await
            .is_err()
        );
        assert!(argv(&log).is_empty(), "{:?}", argv(&log));
    }

    #[tokio::test]
    async fn paste_duplicate_names_refused_before_sending() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for mode in [PasteMode::Move, PasteMode::Copy] {
            let err = adb
                .fs_op(
                    S,
                    &[],
                    paste(&["/sdcard/a/f", "/sdcard/b/f"], "/sdcard/c", mode, &["f"]),
                )
                .await
                .expect_err("duplicate");
            assert!(
                matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("same name")),
                "{err:?}"
            );
        }
        let items = vec!["/sdcard/a/f".to_owned(), "/sdcard/b/f".to_owned()];
        assert!(
            adb.paste_conflicts(S, &[], &items, "/sdcard/c")
                .await
                .is_err()
        );
        assert!(argv(&log).is_empty(), "nothing spawned: {:?}", argv(&log));
    }

    #[tokio::test]
    async fn paste_names_differing_only_in_case_refused() {
        // Shared storage is case-insensitive: `F` would replace `f`.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for (a, b) in [
            ("/sdcard/a/F", "/sdcard/b/f"),
            ("/sdcard/a/Ärende.TXT", "/sdcard/b/ärende.txt"),
        ] {
            let err = adb
                .fs_op(
                    S,
                    &[],
                    paste(
                        &[a, b],
                        "/sdcard/c",
                        PasteMode::Move,
                        &[name_of(a), name_of(b)],
                    ),
                )
                .await
                .expect_err(a);
            match &err {
                AdbError::DeviceRefused { reason } => {
                    assert!(reason.contains("same name"), "{reason}");
                    // The refusal names both items.
                    assert!(reason.contains(a), "{reason}");
                    assert!(reason.contains(b), "{reason}");
                }
                other => panic!("{other:?}"),
            }
            let items = vec![a.to_owned(), b.to_owned()];
            assert!(
                adb.paste_conflicts(S, &[], &items, "/sdcard/c")
                    .await
                    .is_err()
            );
        }
        assert!(argv(&log).is_empty(), "nothing spawned: {:?}", argv(&log));
        // Different names still go.
        adb.fs_op(
            S,
            &[],
            paste(
                &["/sdcard/a/f", "/sdcard/b/g"],
                "/sdcard/c",
                PasteMode::Copy,
                &[],
            ),
        )
        .await
        .expect("pasted");
    }

    #[tokio::test]
    async fn paste_same_folder_through_data_media_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for (item, dest) in [
            ("/storage/emulated/0/a/x", "/data/media/0/a"),
            ("/data/media/0/a/x", "/sdcard/a"),
            ("/data/media/10/a/x", "/storage/emulated/10/a/"),
        ] {
            let err = adb
                .fs_op(
                    S,
                    &[],
                    paste(&[item], dest, PasteMode::Move, &[name_of(item)]),
                )
                .await
                .expect_err(dest);
            assert!(
                matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("another folder")),
                "{item} -> {dest}: {err:?}"
            );
        }
        assert!(same_place("/data/media/0/a", "/sdcard/a"));
        assert!(!same_place("/data/media/0/a", "/storage/emulated/10/a"));
        assert!(!same_place("/data/media/obb/a", "/storage/emulated/obb/a"));
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn paste_into_itself_through_data_media_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        for (item, dest) in [
            ("/storage/emulated/0/a", "/data/media/0/a/b"),
            ("/data/media/0/a", "/sdcard/a"),
            // Replacing `/data/media/0/a/x` would delete the item's folder.
            ("/storage/emulated/0/a/x/x", "/data/media/0/a"),
        ] {
            let err = adb
                .fs_op(
                    S,
                    &[],
                    paste(&[item], dest, PasteMode::Move, &[name_of(item)]),
                )
                .await
                .expect_err(dest);
            assert!(
                matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("into itself")),
                "{item} -> {dest}: {err:?}"
            );
        }
        assert!(argv(&log).is_empty());
    }

    #[tokio::test]
    async fn paste_script_refuses_the_same_file_before_rm() {
        // Two names for one file in two folders (on a device: the
        // `/data/media` and `/storage/emulated` views): a replace must not
        // remove the source. A hard link stands in for the FUSE view here.
        let (_t, root) = real_tmp();
        let script = with_area(PASTE_SCRIPT, &root);
        std::fs::create_dir_all(root.join("v1")).expect("dir");
        std::fs::create_dir_all(root.join("v2")).expect("dir");
        std::fs::write(root.join("v1/f"), "data").expect("file");
        std::fs::hard_link(root.join("v1/f"), root.join("v2/f")).expect("link");
        let (v1, v2) = (root.join("v1"), root.join("v2"));
        for mode in ["move", "copy"] {
            assert_eq!(run(&script, &[s(&v1), "f", s(&v2), mode, "1"]).0, Some(69));
            assert_eq!(
                std::fs::read_to_string(root.join("v1/f")).expect("v1"),
                "data"
            );
            assert_eq!(
                std::fs::read_to_string(root.join("v2/f")).expect("v2"),
                "data"
            );
        }
        // The `-ef` checks come before the only `rm`.
        let ef = PASTE_SCRIPT.find("-ef").expect("an -ef check");
        let rm = PASTE_SCRIPT.find("rm -rf").expect("rm");
        assert!(ef < rm);
        assert_eq!(PASTE_SCRIPT.matches("rm -rf").count(), 1);
    }

    // ---- Fix round 1, I-1: root never changes shared storage ----

    /// The root check of the device-side shared-storage guard.
    const ROOT_CHECK: &str = r#"u=$(id -u)"#;
    /// The guard's list of shared-storage places, as the device sees them.
    const SHARED_LIST: &str = "/storage/*|/sdcard|/sdcard/*|/data/media/*|/mnt/*";

    /// `script` with `root` as a user area, run as if by root (the uid
    /// check always true), with `<root>/shared` standing in for shared
    /// storage.
    fn as_root_with_shared(script: &str, root: &Path) -> String {
        let script = with_area(script, root);
        assert!(
            script.contains(ROOT_CHECK),
            "the root check is in the script"
        );
        assert!(
            script.contains(SHARED_LIST),
            "the shared list is in the script"
        );
        script
            .replace(ROOT_CHECK, "u=0")
            .replace(SHARED_LIST, &format!("{}/shared/*", root.display()))
            .replace("/storage/emulated/", &format!("{}/shared/", root.display()))
    }

    /// A user area with `shared/0/a.txt`, `shared/0/Android/data/x` and
    /// `app/sd` a link to `shared/0` (one an app could plant in its own
    /// data), and an empty `tmp/`.
    fn shared_layout() -> (tempfile::TempDir, std::path::PathBuf) {
        let (t, root) = real_tmp();
        std::fs::create_dir_all(root.join("shared/0/Android/data")).expect("shared");
        std::fs::write(root.join("shared/0/a.txt"), "keep").expect("a");
        std::fs::write(root.join("shared/0/Android/data/x"), "app").expect("x");
        std::fs::create_dir_all(root.join("app")).expect("app");
        std::fs::create_dir_all(root.join("tmp")).expect("tmp");
        std::os::unix::fs::symlink(root.join("shared/0"), root.join("app/sd")).expect("link");
        (t, root)
    }

    #[test]
    fn root_changes_nothing_in_shared_storage_reached_through_a_link() {
        let (_t, root) = shared_layout();
        let script = as_root_with_shared(FS_SCRIPT, &root);
        let sd = root.join("app/sd");
        for (name, op, new) in [
            ("a.txt", "delete", ""),
            ("a.txt", "rename", "b.txt"),
            ("n.txt", "newfile", ""),
            ("dir", "mkdir", ""),
        ] {
            assert_eq!(
                run(&script, &[s(&sd), name, op, new]).0,
                Some(73),
                "{op} {name}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(root.join("shared/0/a.txt")).expect("kept"),
            "keep"
        );
        assert!(!root.join("shared/0/b.txt").exists());
        assert!(!root.join("shared/0/n.txt").exists());
        assert!(!root.join("shared/0/dir").exists());
        // Android/data stays root's (bind-mounted app folders, by design).
        let data = root.join("app/sd/Android/data");
        assert_eq!(run(&script, &[s(&data), "x", "delete", ""]).0, Some(0));
        assert!(!root.join("shared/0/Android/data/x").exists());
        // Outside shared storage root works as before.
        let tmp = root.join("tmp");
        assert_eq!(run(&script, &[s(&tmp), "n", "newfile", ""]).0, Some(0));
    }

    #[test]
    fn root_never_pastes_into_or_moves_out_of_shared_storage() {
        let (_t, root) = shared_layout();
        let script = as_root_with_shared(PASTE_SCRIPT, &root);
        let (shared, tmp) = (root.join("shared/0"), root.join("tmp"));
        // A Move out of shared storage removes nothing as root.
        assert_eq!(
            run(&script, &[s(&shared), "a.txt", s(&tmp), "move", "0"]).0,
            Some(73)
        );
        assert!(root.join("shared/0/a.txt").exists());
        assert!(!root.join("tmp/a.txt").exists());
        // Into shared storage through a link in app data: nothing written.
        std::fs::write(root.join("tmp/t.txt"), "t").expect("t");
        let sd = root.join("app/sd");
        assert_eq!(
            run(&script, &[s(&tmp), "t.txt", s(&sd), "copy", "0"]).0,
            Some(73)
        );
        assert!(!root.join("shared/0/t.txt").exists());
        // The conflicts check of a paste into it refuses too.
        let conflicts = as_root_with_shared(PASTE_CONFLICTS_SCRIPT, &root);
        assert_eq!(run(&conflicts, &[s(&sd), "a.txt"]).0, Some(73));
    }

    #[tokio::test]
    async fn the_shared_storage_refusal_is_its_own_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*\"'sh' '-c'\"*", "").exit(73)]);
        let err = adb
            .fs_op(S, &[], FsOp::NewFile("/data/local/tmp/l/x".into()))
            .await
            .expect_err("refused");
        assert!(matches!(err, AdbError::SharedStorageAsRoot), "{err:?}");
        assert_eq!(
            err.to_string(),
            "shared storage is changed only as the shell user, so nothing was changed"
        );
    }

    // ---- Fix round 2: the guard's exemption is anchored, and it fails closed ----

    /// Runs only the guard `aemu_rs <path>` with a stand-in `id` (`id_body`
    /// its shell text): "refuse" when it refuses root, else "allow".
    fn guard_says(id_body: &str, path: &str) -> String {
        let (_t, root) = real_tmp();
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        let id = bin.join("id");
        std::fs::write(&id, format!("#!/bin/sh\n{id_body}\n")).expect("id");
        std::fs::set_permissions(&id, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("mode");
        let script = format!(
            "{}aemu_rs \"$1\" && echo refuse || echo allow",
            root_shared_fn!()
        );
        let path_var = format!("{}:/usr/bin:/bin", bin.display());
        let out = std::process::Command::new("sh")
            .args(["-c", &script, "sh", path])
            .env("PATH", path_var)
            .output()
            .expect("sh");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// `Android/data` and `Android/obb` stay root's only right below a
    /// volume's root, and only below the folder itself: a deep
    /// `Download/Android/data/x`, or `Android/data` itself, is refused.
    #[test]
    fn the_android_data_exemption_is_anchored_to_the_volume_root() {
        for refused in [
            "/sdcard/Download/Android/data/x",
            "/storage/emulated/0/Download/Android/data/x",
            "/storage/emulated/0/a/b/android/OBB/x",
            "/sdcard/Android/data",
            "/storage/emulated/0/Android/DATA",
            "/storage/emulated/0/Android/obb",
            "/data/media/0/Android/data",
            "/data/media/0/Download/Android/data/x",
            "/storage/emulated/0/a.txt",
            "/mnt/user/0/emulated/0/Android/data/pkg/f",
        ] {
            assert_eq!(guard_says("echo 0", refused), "refuse", "{refused}");
        }
        for allowed in [
            "/sdcard/Android/data/pkg/f",
            "/storage/emulated/0/Android/data/pkg",
            "/storage/emulated/10/android/OBB/pkg/x",
            "/storage/self/primary/Android/data/pkg/f",
            "/data/media/0/Android/data/pkg/f",
            "/storage/1234-ABCD/Android/data/pkg/f",
            "/data/local/tmp/x",
            "/data/data/com.x/files/f",
        ] {
            assert_eq!(guard_says("echo 0", allowed), "allow", "{allowed}");
        }
    }

    /// The guard refuses shared storage when the user id can't be told (`id`
    /// fails or prints nothing); the shell user is never refused.
    #[test]
    fn the_guard_fails_closed_when_the_user_is_unknown() {
        let shared = "/storage/emulated/0/a.txt";
        assert_eq!(guard_says("exit 1", shared), "refuse");
        assert_eq!(guard_says("exit 0", shared), "refuse");
        assert_eq!(guard_says("echo x", shared), "refuse");
        assert_eq!(guard_says("echo 2000", shared), "allow");
        assert_eq!(guard_says("exit 1", "/data/local/tmp/x"), "allow");
    }
}

/// M7 T16: the DEX dump scripts, run on this computer's `sh` where they
/// can be.
#[cfg(all(test, unix))]
mod dex_dump_tests {
    use super::*;

    fn real_tmp() -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real = tmp.path().canonicalize().expect("real path");
        (tmp, real)
    }

    /// Runs `script` on this computer's `sh` with `args` (and `PATH`
    /// starting at `bin`, when given); its stdout.
    fn sh_out(script: &str, args: &[&str], bin: Option<&Path>) -> String {
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(script).arg("sh").args(args);
        if let Some(bin) = bin {
            cmd.env("PATH", format!("{}:/usr/bin:/bin", bin.display()));
        }
        String::from_utf8_lossy(&cmd.output().expect("sh").stdout).into_owned()
    }

    #[test]
    fn dex_pull_reads_only_the_apps_folders() {
        let inside = |path: &str| {
            let script = format!(
                "{}aemu_inside \"$1\" \"$2\" && echo in || echo out",
                dex_inside_fn!()
            );
            sh_out(&script, &[path, "com.a"], None).trim().to_owned()
        };
        for ok in [
            "/data/data/com.a/files/x.dex",
            "/data/user/0/com.a/code_cache/y.jar",
            "/data/user/10/com.a/cache/aemu-dex-ab/d-0.dex",
            "/data/app/~~x/com.a-1/base.apk",
            "/data/local/tmp/p.dex",
        ] {
            assert_eq!(inside(ok), "in", "{ok}");
        }
        for refused in [
            "/data/data/com.b/x.dex",
            "/data/data/com.a",
            "/data/data/com.a/",
            "/data/data/com.ab/x",
            "/data/user/0x/com.a/x",
            "/data/user//com.a/x",
            "/data/user/0/com.b/files/com.a/x",
            "/data/local/tmp/aemu-frida/17.32.1/aemu-fs",
            "/data/local/tmp/aemu-upload-ab/x",
            "/data/local/tmp/",
            "/sdcard/x.dex",
            "/data/system/x",
        ] {
            assert_eq!(inside(refused), "out", "{refused}");
        }
    }

    #[test]
    fn dex_pull_refuses_before_reading_anything() {
        const REFUSED: &str = "5555aaaa5555aaaa";
        let run = |path: &str, max: &str| {
            sh_out(
                DEX_PULL_SCRIPT,
                &[
                    path,
                    "com.a",
                    max,
                    "0123456789abcdef",
                    REFUSED,
                    "bbbbbbbbbbbbbbbb",
                ],
                None,
            )
        };
        for path in [
            "/sdcard/x.dex",
            "/data/data/com.a/../com.b/x.dex",
            "/data/data/com.a//x.dex",
            "/data/data/com.a/./x.dex",
            "/data/data/com.a/x/..",
            "/data/local/tmp/aemu-frida/x",
            // Inside, but not a file on this computer.
            "/data/data/com.a/files/x.dex",
        ] {
            assert_eq!(run(path, "100"), REFUSED, "{path}");
        }
        assert_eq!(run("/data/data/com.a/x.dex", "1e9"), REFUSED);
        assert_eq!(run("/data/data/com.a/x.dex", ""), REFUSED);
        // The fd it reads is checked again where it really leads.
        assert!(DEX_READ_SCRIPT.contains(r#"exec 3<"$1"; "#));
        assert!(DEX_READ_SCRIPT.contains(r#"aemu_at=$(readlink /proc/$$/fd/3)"#));
        assert!(DEX_READ_SCRIPT.contains(r#"aemu_inside "$aemu_at" "$2""#));
        assert!(
            DEX_READ_SCRIPT.contains(r#"[ "$aemu_s" -le "$3" ] || { printf %s "$6"; exit 0; }"#)
        );
        assert!(DEX_READ_SCRIPT.ends_with(r#"cat <&3 && printf %s "$4""#));
    }

    /// Final review item 5: the copy runs as the app's own uid for its
    /// folders (a FIFO or a link it swaps in reaches only what the app can
    /// read itself), as the shell user under `/data/local/tmp/`, and as root
    /// only under `/data/app/`, which the app can't change.
    #[test]
    fn dex_pull_drops_to_the_apps_uid() {
        assert!(
            !DEX_PULL_SCRIPT.contains("exec 3<"),
            "root never opens the file"
        );
        assert!(DEX_PULL_SCRIPT.contains(r#"/data/app/?*) aemu_u=0;; "#));
        assert!(DEX_PULL_SCRIPT.contains(r#"/data/local/tmp/?*) aemu_u=2000;; "#));
        assert!(DEX_PULL_SCRIPT.contains(r#"aemu_u=$(stat -c %u /data/data/"$2")"#));
        assert!(DEX_PULL_SCRIPT.contains(r#"aemu_u=$(stat -c %u /data/user/"$aemu_n"/"$2")"#));
        assert!(DEX_PULL_SCRIPT.contains(r#"[ "$aemu_u" -ge 10000 ]"#));
        assert!(DEX_PULL_SCRIPT.ends_with(
            r#"exec su "$aemu_u" sh -c "$7" aemu-dex-read "$1" "$2" "$3" "$4" "$5" "$6" "$aemu_u""#
        ));
        assert!(DEX_READ_SCRIPT.starts_with(r#"[ "$(id -u)" = "$7" ] || exit 125; "#));
        assert!(DEX_READ_SCRIPT.contains(r#"exec 3<"$1"; "#));
        assert!(DEX_READ_SCRIPT.ends_with(r#"cat <&3 && printf %s "$4""#));
    }

    /// Final review item 5: a dump folder is removed relative to its
    /// checked parent (held as the working folder), never by its path again.
    #[test]
    fn dex_dir_remove_and_sweep_remove_relative_to_the_checked_parent() {
        for script in [DEX_DIR_REMOVE_SCRIPT, DEX_DIR_SWEEP_SCRIPT] {
            assert!(!script.contains(r#"rm -rf -- "$d""#), "{script}");
            assert!(
                script.contains(r#"cd -P -- "${d%/*}" 2>/dev/null"#),
                "{script}"
            );
        }
        assert!(DEX_DIR_REMOVE_SCRIPT.contains(r#"rm -rf -- "./$2""#));
        assert!(DEX_DIR_SWEEP_SCRIPT.contains(r#"rm -rf -- "./$n""#));
        assert!(DEX_DIR_SWEEP_SCRIPT.contains(r#"[ "$p" = "$c" ]"#));
    }

    #[test]
    fn dex_script_arguments_are_checked() {
        let m = ("0123456789abcdef", "5555aaaa5555aaaa", "bbbbbbbbbbbbbbbb");
        let args = dex_pull_args("/data/data/com.a/x.dex", "com.a", 7, m.0, m.1, m.2).unwrap();
        assert_eq!(
            args,
            [
                "sh",
                "-c",
                DEX_PULL_SCRIPT,
                "sh",
                "/data/data/com.a/x.dex",
                "com.a",
                "7",
                m.0,
                m.1,
                m.2,
                DEX_READ_SCRIPT
            ]
        );
        assert!(dex_pull_args("data/x", "com.a", 7, m.0, m.1, m.2).is_none());
        assert!(dex_pull_args("/data/x\n/y", "com.a", 7, m.0, m.1, m.2).is_none());
        assert!(
            dex_pull_args(&format!("/{}", "a".repeat(4096)), "com.a", 7, m.0, m.1, m.2).is_none()
        );
        assert!(dex_pull_args("/data/x", "com.a;reboot", 7, m.0, m.1, m.2).is_none());
        assert!(dex_pull_args("/data/x", "com.a", 7, "x y", m.1, m.2).is_none());
        assert!(dex_pull_args("/data/x", "com.a", 7, m.0, m.0, m.2).is_none());

        assert_eq!(
            dex_dir_remove_args("com.a", "aemu-dex-ab12").unwrap(),
            [
                "sh",
                "-c",
                DEX_DIR_REMOVE_SCRIPT,
                "sh",
                "com.a",
                "aemu-dex-ab12"
            ]
        );
        for dir in [
            "aemu-dex-",
            "aemu-dex-AB",
            "aemu-dex-../x",
            "x",
            "aemu-dex-ab/c",
        ] {
            assert!(dex_dir_remove_args("com.a", dir).is_none(), "{dir}");
        }
        assert!(dex_dir_remove_args("../x", "aemu-dex-ab").is_none());
        assert_eq!(dex_dir_sweep_args(), ["sh", "-c", DEX_DIR_SWEEP_SCRIPT]);
    }

    #[test]
    fn dex_dir_remove_refuses_bad_arguments_and_removes_only_real_folders() {
        assert_eq!(
            sh_out(DEX_DIR_REMOVE_SCRIPT, &["com.a;x", "aemu-dex-ab"], None).trim(),
            "error arguments"
        );
        assert_eq!(
            sh_out(DEX_DIR_REMOVE_SCRIPT, &["com.a", "aemu-dex-../x"], None).trim(),
            "error arguments"
        );
        assert_eq!(
            sh_out(DEX_DIR_REMOVE_SCRIPT, &["com.a", "aemu-dex-"], None).trim(),
            "error arguments"
        );
        // Nothing of that name on this computer: nothing removed, ok.
        assert_eq!(
            sh_out(DEX_DIR_REMOVE_SCRIPT, &["com.a", "aemu-dex-ab"], None).trim(),
            "ok"
        );
        assert!(DEX_DIR_REMOVE_SCRIPT.contains(r#"if [ -d "$d" ] && [ ! -L "$d" ]; then "#));
        assert!(DEX_DIR_REMOVE_SCRIPT.contains(r#"p=$(pwd -P) || exit 3; "#));
    }

    #[test]
    fn dex_dir_sweep_removes_only_dump_folders() {
        // The command the plan names, run as root on Research devices.
        assert!(
            DEX_DIR_SWEEP_SCRIPT
                .starts_with("find /data/user/*/*/cache -maxdepth 1 -name 'aemu-dex-*' -type d")
        );
        // The script with `/data/user` and `/data/data` moved into folders
        // of this computer. As on a device, user 0's folder is a link to
        // the data folder (review R1).
        let (_t, root) = real_tmp();
        let users = root.join("user");
        let data = root.join("data");
        let script = DEX_DIR_SWEEP_SCRIPT
            .replace("/data/user", users.to_str().expect("utf8"))
            .replace("/data/data", data.to_str().expect("utf8"));
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        std::fs::create_dir_all(&data).expect("data");
        std::fs::create_dir_all(&users).expect("users");
        std::os::unix::fs::symlink(&data, users.join("0")).expect("user 0 link");
        for d in [
            "0/com.a/cache/aemu-dex-0a1b",
            "0/com.a/cache/aemu-dex-XYZ",
            "10/com.b/cache/aemu-dex-ff",
            "elsewhere/cache/aemu-dex-ee",
        ] {
            std::fs::create_dir_all(users.join(d)).expect("dir");
        }
        // An app's cache swapped for a link: never entered.
        std::fs::create_dir_all(users.join("11/com.c")).expect("dir");
        std::os::unix::fs::symlink(users.join("elsewhere/cache"), users.join("11/com.c/cache"))
            .expect("link");
        let log = root.join("rm.log");
        let found = [
            "0/com.a/cache/aemu-dex-0a1b",
            "0/com.a/cache/aemu-dex-XYZ",
            "0/com.a/cache/aemu-dex-",
            "0/com.a/cache/aemu-dex-ab/../../x",
            "10/com.b/cache/aemu-dex-ff",
            "11/com.c/cache/aemu-dex-ee",
        ]
        .map(|f| format!("'{}/{f}'", users.display()));
        let fake = |name: &str, body: &str| {
            let p = bin.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write");
            std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .expect("mode");
        };
        fake("find", &format!("printf '%s\\n' {}", found.join(" ")));
        fake(
            "rm",
            &format!("echo \"$(pwd -P) $*\" >> '{}'", log.display()),
        );
        assert_eq!(sh_out(&script, &[], Some(&bin)).trim(), "ok");
        let removed = std::fs::read_to_string(&log).expect("log");
        let u = users.display();
        assert_eq!(
            removed.lines().collect::<Vec<_>>(),
            [
                format!("{}/com.a/cache -rf -- ./aemu-dex-0a1b", data.display()),
                format!("{u}/10/com.b/cache -rf -- ./aemu-dex-ff"),
            ]
        );
    }
}
