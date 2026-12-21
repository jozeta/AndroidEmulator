//! Who owns a device database, and keeping that app stopped while the
//! database is copied for editing (decisions 9 and 10 of the SQLite editor
//! plan). A database can be edited only when its path names one app's data
//! folder (`/data/data/<pkg>/…`, `/data/user/<n>/<pkg>/…` or
//! `/data/user_de/<n>/<pkg>/…`), and only when that app can be stopped:
//! installed, not persistent, not sharing a system user id. Every other
//! database is browse-only, with the reason.
//!
//! Device output (`dumpsys package`, `ps`, `pidof`) is hostile: it is read
//! bounded, and the running check compares names with a quoted `case`
//! pattern on the device, never a regex.

#![deny(clippy::indexing_slicing)]

use super::Target;
use super::access::{AccessKind, DataAccess, access_kind};
use super::files::fresh_marker;
use super::save::{Step, step, step_error};
use crate::state::uerr;
use aemu_adb::valid_package_name;
use aemu_sdk::UserError;
use aemu_sqlite::EditPaths;
use std::fmt;
use std::path::Path;
use std::time::Duration;

/// Why a database outside an app's data folder can't be edited.
pub const NO_OWNER: &str = "Only databases in an app's data folder can be edited, since that app is stopped while it's written. This one can be browsed.";
/// Why a database another user's (or a device-protected) folder can't be
/// edited without root.
pub const EDIT_NEEDS_ROOT: &str = "Editing this database needs root. Use a Research device.";

/// The most of `dumpsys package <pkg>` that is read.
pub(crate) const MAX_OWNER_DUMP: usize = 512 * 1024;
/// The wait for `dumpsys package`.
const DUMP_TIMEOUT: Duration = Duration::from_secs(30);
/// The wait for the running check.
const RUNNING_TIMEOUT: Duration = Duration::from_secs(30);
/// The most the running check may print.
const RUNNING_CAP: usize = 4 * 1024;
/// The first app id an installed app gets (`Process.FIRST_APPLICATION_UID`).
const FIRST_APP_ID: u64 = 10_000;
/// The most digits of a user number in a path.
const MAX_USER_DIGITS: usize = 6;

/// The app whose data folder holds a database, and the user it runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbOwner {
    pub package: String,
    pub user: u32,
}

/// The app that owns `path` (decision 10): `/data/data/<pkg>/…` (user 0),
/// `/data/user/<n>/<pkg>/…` and `/data/user_de/<n>/<pkg>/…`, with `n` up to
/// six digits. `None` for any other path, a path with an empty, `.` or `..`
/// part, and one that ends at the package folder.
pub fn db_owner(path: &str) -> Option<DbOwner> {
    let rest = path.strip_prefix('/')?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return None;
    }
    let (user, package, after) = match parts.as_slice() {
        ["data", "data", package, after @ ..] => (0, *package, after),
        ["data", "user" | "user_de", n, package, after @ ..] => (user_number(n)?, *package, after),
        _ => return None,
    };
    if after.is_empty() || !valid_package_name(package) {
        return None;
    }
    Some(DbOwner {
        package: package.to_owned(),
        user,
    })
}

/// A user number: 1 to 6 ASCII digits, no leading zero (but `0`).
fn user_number(s: &str) -> Option<u32> {
    let digits =
        !s.is_empty() && s.len() <= MAX_USER_DIGITS && s.bytes().all(|b| b.is_ascii_digit());
    if !digits || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

/// Why the database at `path` can't be edited on a device where adbd runs
/// as root (`root`) or not; `None` when it can, as far as the path tells.
/// Without root only `run-as`'s folders work (`/data/data/<pkg>` and
/// `/data/user/0/<pkg>`).
pub fn db_edit_block(root: bool, path: &str) -> Option<&'static str> {
    let Some(owner) = db_owner(path) else {
        return Some(NO_OWNER);
    };
    if root {
        return None;
    }
    // `run-as` reaches only the owner's own folders of user 0.
    match access_kind(false, path) {
        AccessKind::RunAs(package) if package == owner.package && owner.user == 0 => None,
        _ => Some(EDIT_NEEDS_ROOT),
    }
}

/// What `dumpsys package` says about the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerFacts {
    /// The package has a `Package [<pkg>]` block.
    pub installed: bool,
    /// `PERSISTENT` is in its `flags=` or `pkgFlags=`.
    pub persistent: bool,
    /// It has a `sharedUser=`, or no app id of 10000 or more.
    pub shared_user: bool,
    /// The app id every block names (`userId=`/`appId=`), when they agree
    /// and it is an app's (10000 to 99999); `None` marks the app shared.
    pub app_id: Option<u32>,
}

/// The uids of one Android user: an app's uid is `user * 100000 + appId`.
pub(crate) const PER_USER_RANGE: u64 = 100_000;

/// The uid the app with `app_id` runs as for `user` (`UserHandle.getUid`).
pub fn app_uid(user: u32, app_id: u32) -> u64 {
    u64::from(user) * PER_USER_RANGE + u64::from(app_id)
}

/// The device script that proves where the database really is, run with
/// the access the copy and the save use: `$1` is the path, `$2` the marker.
/// It enters the file's folder with `cd -P` (every link in the folders
/// resolved) and prints `D`, the file's numeric owner (`stat -c %u`, the
/// link itself never followed) and the resolved folder, or, when the file
/// itself is a link, `L` and where it leads (`readlink -f`); each on its
/// own line, then the marker. A folder or file that can't be read prints
/// no marker. `$0` is the placeholder `sh`.
pub(crate) const RESOLVE_SCRIPT: &str = r#"cd -P -- "${1%/*}" 2>/dev/null || exit 0; f=${1##*/}; if [ -L "$f" ]; then t=$(readlink -f -- "$f") || exit 0; printf 'L\n%s%s' "$t" "$2"; else u=$(stat -c %u -- "$f" 2>/dev/null) || exit 0; p=$(pwd -P; printf x); printf 'D\n%s\n%s%s' "$u" "${p%?x}" "$2"; fi"#;

/// Where a database was found to be (see [`RESOLVE_SCRIPT`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// The file's owner uid and its folder with every link resolved.
    Dir { uid: u64, dir: String },
    /// The file itself is a link, leading here.
    Link(String),
}

/// Reads [`RESOLVE_SCRIPT`]'s answer (the marker already taken off).
pub(crate) fn parse_resolved(body: &[u8]) -> Option<Resolved> {
    let text = std::str::from_utf8(body).ok()?;
    if let Some(target) = text.strip_prefix("L\n") {
        return (!target.is_empty()).then(|| Resolved::Link(target.to_owned()));
    }
    let (uid, dir) = text.strip_prefix("D\n")?.split_once('\n')?;
    let digits = !uid.is_empty() && uid.len() <= 19 && uid.bytes().all(|b| b.is_ascii_digit());
    if !digits || dir.is_empty() {
        return None;
    }
    Some(Resolved::Dir {
        uid: uid.parse().ok()?,
        dir: dir.to_owned(),
    })
}

/// Why a database reached through a link isn't edited.
pub(crate) fn through_link(resolved: &str) -> String {
    format!(
        "This database is reached through a link; open it from {}.",
        shown(resolved)
    )
}

/// Device text for a message: at most 512 characters, through the shared
/// sanitiser (control characters drawn visibly, bidi and other invisible
/// format characters dropped).
fn shown(s: &str) -> String {
    let cut: String = s.chars().take(512).collect();
    aemu_adb::sanitize_line(&cut, false)
}

/// Proves on the device that `remote` is `owner`'s file: its folder, with
/// every link resolved, must still be in `owner`'s data folder of the same
/// user, the file itself no link, and its owner uid the app's
/// (`app_uid(owner.user, app_id)`). Returns the resolved path, which every
/// later read uses, so the file copied is the file checked.
pub(crate) async fn resolve_owned(
    t: &Target,
    remote: &str,
    owner: &DbOwner,
    app_id: u32,
) -> Result<String, UserError> {
    let name = remote.rsplit('/').next().unwrap_or("");
    let marker = fresh_marker();
    let access = DataAccess::for_path(t, remote);
    let words = ["sh", "-c", RESOLVE_SCRIPT, "sh", remote, marker.as_str()];
    let answer = match step(t, &access, &words, &marker, RESOLVE_CAP, RESOLVE_TIMEOUT).await {
        Step::Done(body) => parse_resolved(&body),
        Step::Refused(_) => None,
        other => {
            return Err(uerr(
                "Couldn't check where the database is",
                "Check that the device is still running and try again.",
                step_error(other),
            ));
        }
    };
    let refuse = |why: String| Err(uerr("This database can't be edited", why, ""));
    let (uid, dir) = match answer {
        Some(Resolved::Dir { uid, dir }) => (uid, dir),
        Some(Resolved::Link(target)) => return refuse(through_link(&target)),
        None => {
            return Err(uerr(
                "Couldn't check where the database is",
                "Check that the file still exists on the device and try again.",
                "",
            ));
        }
    };
    let resolved = format!("{dir}/{name}");
    let same_owner = aemu_adb::validate_remote_path(&resolved).is_ok()
        && db_owner(&resolved).as_ref() == Some(owner);
    if !same_owner {
        return refuse(through_link(&resolved));
    }
    if uid != app_uid(owner.user, app_id) {
        return refuse(format!("This database isn't owned by {}.", app_name(owner)));
    }
    Ok(resolved)
}

/// The most the resolve script may print, and its wait.
const RESOLVE_CAP: usize = 16 * 1024;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

/// The facts of `package` from `dumpsys package` output: only the lines of
/// its `Package [<pkg>]` blocks count (an updated system app has two), at
/// most [`MAX_OWNER_DUMP`] bytes of it. Any block with `PERSISTENT`, a
/// `sharedUser=` or an app id under 10000 marks the app; an app id that
/// can't be found counts as shared (fails toward refusing).
pub(crate) fn parse_owner_facts(dumpsys: &[u8], package: &str) -> OwnerFacts {
    let text = String::from_utf8_lossy(dumpsys.get(..MAX_OWNER_DUMP).unwrap_or(dumpsys));
    let head = format!("Package [{package}]");
    let mut facts = OwnerFacts {
        installed: false,
        persistent: false,
        shared_user: false,
        app_id: None,
    };
    // Whether every block named an app id, all the same and an app's.
    let mut app_ids_ok = true;
    let mut seen_id: Option<u64> = None;
    // The indent of the block's head line, and whether it named an app id.
    let mut block: Option<(usize, bool)> = None;
    for line in text.lines() {
        let fact = line.trim_start();
        let indent = line.len() - fact.len();
        if let Some((head_indent, has_id)) = block.as_mut() {
            if fact.is_empty() || indent > *head_indent {
                read_fact(fact, &mut facts, has_id, &mut app_ids_ok, &mut seen_id);
                continue;
            }
            // A line as far out as the head ends the block.
            if !*has_id {
                app_ids_ok = false;
            }
            block = None;
        }
        let is_head = fact
            .strip_prefix(head.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' ') || rest.starts_with(':'));
        if is_head {
            facts.installed = true;
            block = Some((indent, false));
        }
    }
    if block.is_some_and(|(_, has_id)| !has_id) {
        app_ids_ok = false;
    }
    if facts.installed && app_ids_ok {
        facts.app_id = seen_id.and_then(|id| u32::try_from(id).ok());
    }
    if facts.installed && facts.app_id.is_none() {
        facts.shared_user = true;
    }
    facts
}

/// Reads one line of a `Package [<pkg>]` block into `facts`.
fn read_fact(
    fact: &str,
    facts: &mut OwnerFacts,
    has_id: &mut bool,
    app_ids_ok: &mut bool,
    seen_id: &mut Option<u64>,
) {
    for key in ["flags=[", "pkgFlags=["] {
        if let Some(rest) = fact.strip_prefix(key) {
            let list = rest.split(']').next().unwrap_or("");
            if list.split_whitespace().any(|f| f == "PERSISTENT") {
                facts.persistent = true;
            }
        }
    }
    if fact.starts_with("sharedUser=") {
        facts.shared_user = true;
    }
    for word in fact.split_whitespace() {
        let Some(value) = word
            .strip_prefix("userId=")
            .or_else(|| word.strip_prefix("appId="))
        else {
            continue;
        };
        *has_id = true;
        let digits: String = value
            .chars()
            .take_while(char::is_ascii_digit)
            .take(20)
            .collect();
        match digits.parse::<u64>() {
            Ok(id)
                if (FIRST_APP_ID..PER_USER_RANGE).contains(&id)
                    && seen_id.is_none_or(|s| s == id) =>
            {
                *seen_id = Some(id);
            }
            // Under 10000 (a system uid), past one user's range, another
            // block's other id, or not a number: no app id.
            _ => *app_ids_ok = false,
        }
    }
}

/// The device script that tells whether an app runs (decision 9): `$1` is
/// the package, `$2` the marker. A process list without `system_server`
/// isn't the whole device's (a hidden `/proc`) and prints no marker. It
/// prints `running` when `pidof` finds the
/// package or any process name (`ps -A -o NAME=`) is the package or starts
/// with `<pkg>:` (an app's `:service` processes, which `pidof` misses),
/// compared with a quoted `case` pattern, so nothing in the name is a
/// wildcard; else `stopped`; then a newline and the marker. A process list
/// that can't be read prints no marker. `$0` is the placeholder `sh`.
pub(crate) const RUNNING_SCRIPT: &str = r#"set -f; n=$(ps -A -o NAME= 2>/dev/null) && [ -n "$n" ] || { printf 'no process list'; exit 0; }; r=stopped; s=; [ -n "$(pidof -- "$1" 2>/dev/null)" ] && r=running; for p in $n; do [ "$p" = system_server ] && s=1; case "$p" in "$1"|"$1":*) r=running;; esac; done; [ -n "$s" ] || { printf 'no system_server'; exit 0; }; printf '%s\n%s' "$r" "$2""#;

/// Whether the owner runs on the device (see [`RUNNING_SCRIPT`]). The
/// answer is read only from the marked output; anything else is an error.
pub(crate) async fn app_running(t: &Target, owner: &DbOwner) -> Result<bool, String> {
    let marker = fresh_marker();
    let words = [
        "sh",
        "-c",
        RUNNING_SCRIPT,
        "sh",
        owner.package.as_str(),
        marker.as_str(),
    ];
    match step(
        t,
        &DataAccess::Shell,
        &words,
        &marker,
        RUNNING_CAP,
        RUNNING_TIMEOUT,
    )
    .await
    {
        Step::Done(body) => match body.as_slice() {
            b"running\n" => Ok(true),
            b"stopped\n" => Ok(false),
            _ => Err("The device's process list couldn't be read.".to_owned()),
        },
        other => Err(step_error(other)),
    }
}

/// Stops the owner (`am force-stop --user <n>`) and checks it stopped; if it
/// still runs, stops it once more and checks again.
pub(crate) async fn stop_owner(t: &Target, owner: &DbOwner) -> Result<(), UserError> {
    let app = app_name(owner);
    for _ in 0..2 {
        t.adb
            .force_stop_user(&t.serial, &owner.package, owner.user)
            .await
            .map_err(|e| {
                uerr(
                    format!("Couldn't stop {app}"),
                    "Check that the device is still running and try again.",
                    e.to_string(),
                )
            })?;
        if !running_or_error(t, owner).await? {
            return Ok(());
        }
    }
    Err(uerr(
        format!("{app} keeps running"),
        "Close it on the device and try again.",
        "",
    ))
}

/// [`app_running`], its failure as a user error.
pub(crate) async fn running_or_error(t: &Target, owner: &DbOwner) -> Result<bool, UserError> {
    app_running(t, owner).await.map_err(|e| {
        uerr(
            format!("Couldn't check whether {} is running", app_name(owner)),
            "Nothing was copied. Try again.",
            e,
        )
    })
}

/// Reads `dumpsys package` for the owner and refuses an app that can't be
/// stopped safely (not installed, persistent, or sharing a system uid).
pub(crate) async fn check_owner(t: &Target, owner: &DbOwner) -> Result<u32, UserError> {
    let app = app_name(owner);
    let out = t
        .adb
        .exec_out_bytes(
            &t.serial,
            &["dumpsys", "package", owner.package.as_str()],
            MAX_OWNER_DUMP,
            DUMP_TIMEOUT,
        )
        .await
        .map_err(|e| {
            uerr(
                format!("Couldn't read {app}'s details"),
                "Check that the device is still running and try again.",
                e.to_string(),
            )
        })?;
    if out.truncated {
        // Something past the cap might have said more: nothing is assumed.
        return Err(uerr(
            format!("Couldn't read all of {app}'s details"),
            "Its details are too long to check, so it isn't stopped and the database can only be browsed.",
            "",
        ));
    }
    let facts = parse_owner_facts(&out.bytes, &owner.package);
    let refusal = if !facts.installed {
        Some((
            format!("{app} isn't installed"),
            "Only an installed app's databases can be edited. This one can be browsed.",
        ))
    } else if facts.persistent {
        Some((
            format!("{app} is a persistent app"),
            "The system restarts it at once, so it can't be kept stopped while its database is written. This one can be browsed.",
        ))
    } else if facts.shared_user {
        Some((
            format!("{app} shares its user id with other apps"),
            "Other apps or the system run as the same user and may use the database, so it can't be edited. This one can be browsed.",
        ))
    } else {
        None
    };
    match (refusal, facts.app_id) {
        (Some((title, next)), _) => Err(uerr(title, next, "")),
        (None, Some(id)) => Ok(id),
        (None, None) => Err(uerr(
            format!("{app} shares its user id with other apps"),
            "Other apps may use the database, so it can't be edited. This one can be browsed.",
            "",
        )),
    }
}

/// The host SHA-256 of the copied database files (`None`: no such file on
/// the device). Save compares the device's files with these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbHashes {
    pub main: String,
    pub wal: Option<String>,
    pub journal: Option<String>,
}

/// The answer of `EditDatabase`: the edit copy of `remote`, taken while
/// `owner` was stopped. `paths.work` is what the edit worker opens;
/// `CloseDatabase(paths.work)` deletes the whole copy folder.
#[derive(Clone, PartialEq, Eq)]
pub struct DbEditCopy {
    pub request: u64,
    pub remote: String,
    /// `remote` with every link in its folders resolved: the file that was
    /// checked and copied.
    ///
    /// For the save (T7): never trust this path alone. A write must check
    /// it again in the same device run that writes, as the edit copy's
    /// reads do (`DB_EDIT_SCRIPT`): `cd -P` into its folder and require
    /// `pwd -P` to equal it, refuse a link at the file, require the file's
    /// `stat -c %u` to be the app's uid, and then write `./<name>` relative
    /// to that pinned folder.
    pub resolved: String,
    pub owner: DbOwner,
    pub paths: EditPaths,
    pub baseline: DbHashes,
    /// Something to say about the copy (a `-journal` was copied with it).
    pub note: Option<String>,
}

impl fmt::Debug for DbEditCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbEditCopy")
            .field("request", &self.request)
            .field("remote_len", &self.remote.len())
            .field("resolved_len", &self.resolved.len())
            .field("package_len", &self.owner.package.len())
            .field("user", &self.owner.user)
            .field("paths", &self.paths)
            .field("baseline", &self.baseline)
            .field("note_len", &self.note.as_ref().map(String::len))
            .finish()
    }
}

/// The SHA-256 of the file at `path` in lower-case hex, read in pieces.
pub(crate) fn file_sha256(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        match buf.get(..n) {
            Some(read) if n > 0 => ctx.update(read),
            _ => break,
        }
    }
    let digest = ctx.finish();
    Ok(digest.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// The owner's name for messages.
fn app_name(owner: &DbOwner) -> &str {
    &owner.package
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn db_owner_reads_the_three_app_folders() {
        let own = |p: &str| db_owner(p).map(|o| (o.package, o.user));
        assert_eq!(
            own("/data/data/com.x/databases/a.db"),
            Some(("com.x".into(), 0))
        );
        assert_eq!(
            own("/data/user/10/com.x/databases/a.db"),
            Some(("com.x".into(), 10))
        );
        assert_eq!(
            own("/data/user_de/0/com.x/databases/a.db"),
            Some(("com.x".into(), 0))
        );
        assert_eq!(
            own("/data/user/999999/com.x/a.db"),
            Some(("com.x".into(), 999_999))
        );
        for p in [
            "/sdcard/a.db",
            "/data/system/x.db",
            "/data/data/com.x",
            "/data/data/com.x/",
            "/data/data/com.x/../com.y/a.db",
            "/data/data/com.x/./a.db",
            "/data/data/com.x//a.db",
            "/data/user/1234567/com.x/a.db",
            "/data/user/x/com.x/a.db",
            "/data/user//com.x/a.db",
            "/data/user/010/com.x/a.db",
            "/data/data/x;sh/a.db",
            "data/data/com.x/a.db",
            "/data/user_ce/0/com.x/a.db",
            "",
        ] {
            assert_eq!(db_owner(p), None, "{p}");
        }
    }

    #[test]
    fn edit_block_reasons() {
        assert_eq!(db_edit_block(false, "/sdcard/a.db"), Some(NO_OWNER));
        assert_eq!(db_edit_block(true, "/sdcard/a.db"), Some(NO_OWNER));
        assert_eq!(db_edit_block(true, "/data/system/x.db"), Some(NO_OWNER));
        assert_eq!(
            db_edit_block(false, "/data/user_de/0/com.x/databases/a.db"),
            Some(EDIT_NEEDS_ROOT)
        );
        assert_eq!(
            db_edit_block(false, "/data/user/10/com.x/databases/a.db"),
            Some(EDIT_NEEDS_ROOT)
        );
        assert_eq!(
            db_edit_block(true, "/data/user_de/0/com.x/databases/a.db"),
            None
        );
        assert_eq!(
            db_edit_block(false, "/data/data/com.x/databases/a.db"),
            None
        );
        assert_eq!(
            db_edit_block(false, "/data/user/0/com.x/databases/a.db"),
            None
        );
    }

    const DUMP: &str = "\
Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.MAIN:
        1234 com.x/.Main filter 5678
Packages:
  Package [com.x] (a1b2c3):
    userId=10123
    pkg=Package{a1b2c3 com.x}
    codePath=/data/app/com.x-1
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
    pkgFlags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE ]
    User 0: ceDataInode=1 installed=true hidden=false
  Package [com.y] (d4e5f6):
    userId=1000
    sharedUser=SharedUserSetting{abc android.uid.system/1000}
    flags=[ SYSTEM PERSISTENT ]
    pkgFlags=[ SYSTEM PERSISTENT ]
Queries:
  system apps queryable: false
";

    #[test]
    fn owner_facts_parse() {
        let plain = parse_owner_facts(DUMP.as_bytes(), "com.x");
        assert_eq!(
            plain,
            OwnerFacts {
                installed: true,
                persistent: false,
                shared_user: false,
                app_id: Some(10123),
            }
        );
        // Another package's block doesn't count, nor does a name that only
        // starts with the package.
        assert_eq!(
            parse_owner_facts(DUMP.as_bytes(), "com"),
            OwnerFacts {
                installed: false,
                persistent: false,
                shared_user: false,
                app_id: None,
            }
        );
        let y = parse_owner_facts(DUMP.as_bytes(), "com.y");
        assert!(y.installed && y.persistent && y.shared_user, "{y:?}");
        let persistent = "Packages:\n  Package [com.p] (1):\n    userId=10001\n    pkgFlags=[ SYSTEM PERSISTENT ]\n";
        let p = parse_owner_facts(persistent.as_bytes(), "com.p");
        assert!(p.installed && p.persistent && !p.shared_user, "{p:?}");
        let flags_only = "  Package [com.p] (1):\n    userId=10001\n    flags=[ PERSISTENT ]\n";
        assert!(parse_owner_facts(flags_only.as_bytes(), "com.p").persistent);
        let shared = "  Package [com.s] (1):\n    userId=10050\n    sharedUser=SharedUserSetting{abc android.uid.system/1000}\n";
        assert!(parse_owner_facts(shared.as_bytes(), "com.s").shared_user);
        let system_uid = "  Package [com.u] (1):\n    userId=1000\n";
        assert!(parse_owner_facts(system_uid.as_bytes(), "com.u").shared_user);
        let app_id = "  Package [com.a] (1):\n    appId=10050\n";
        assert!(!parse_owner_facts(app_id.as_bytes(), "com.a").shared_user);
        assert_eq!(
            parse_owner_facts(app_id.as_bytes(), "com.a").app_id,
            Some(10050)
        );
        // Blocks that disagree on the id, or an id past one user's range,
        // give no app id and count as shared.
        let differ =
            "  Package [com.d] (1):\n    userId=10001\n  Package [com.d] (2):\n    userId=10002\n";
        let d = parse_owner_facts(differ.as_bytes(), "com.d");
        assert!(d.shared_user && d.app_id.is_none(), "{d:?}");
        let big = "  Package [com.b] (1):\n    userId=100001\n";
        let b = parse_owner_facts(big.as_bytes(), "com.b");
        assert!(b.shared_user && b.app_id.is_none(), "{b:?}");
        // No app id at all fails toward refusing.
        let no_id = "  Package [com.n] (1):\n    flags=[ HAS_CODE ]\n";
        assert!(parse_owner_facts(no_id.as_bytes(), "com.n").shared_user);
        // An updated system app has a second (hidden) block: both count.
        let hidden = "Packages:\n  Package [com.h] (1):\n    userId=10007\n    pkgFlags=[ HAS_CODE ]\nHidden system packages:\n  Package [com.h] (2):\n    userId=10007\n    pkgFlags=[ SYSTEM PERSISTENT ]\n";
        assert!(parse_owner_facts(hidden.as_bytes(), "com.h").persistent);
        // A line outside the block after it ended doesn't count.
        let after = "  Package [com.z] (1):\n    userId=10001\nOther:\n    pkgFlags=[ PERSISTENT ]\n    sharedUser=x\n";
        let z = parse_owner_facts(after.as_bytes(), "com.z");
        assert!(z.installed && !z.persistent && !z.shared_user, "{z:?}");
        assert!(!parse_owner_facts(b"Unable to find package: com.q\n", "com.q").installed);
    }

    /// A small seeded generator, so the random inputs are the same each run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn owner_facts_random_input_never_panics() {
        let pieces: [&[u8]; 14] = [
            b"  Package [com.x] (1):\n",
            b"Package [com.x]",
            b"    userId=",
            b"99999999999999999999999",
            b"10001",
            b"    pkgFlags=[ ",
            b"PERSISTENT",
            b" ]\n",
            b"sharedUser=",
            b"\n",
            b"  ",
            b"\xff\xfe\x00",
            b"appId=",
            b"[",
        ];
        let mut rng = Rng(0x5eed_1234_abcd_0001);
        for _ in 0..2_000 {
            let mut input = Vec::new();
            for _ in 0..rng.below(40) {
                if rng.below(3) == 0 {
                    for _ in 0..rng.below(16) {
                        input.push(rng.next() as u8);
                    }
                } else {
                    input.extend_from_slice(pieces[rng.below(pieces.len())]);
                }
            }
            let _ = parse_owner_facts(&input, "com.x");
        }
        // Past the cap, nothing is read.
        let mut big = vec![b' '; MAX_OWNER_DUMP];
        big.extend_from_slice(b"\n  Package [com.x] (1):\n    userId=10001\n");
        assert!(!parse_owner_facts(&big, "com.x").installed);
    }

    /// Runs [`RUNNING_SCRIPT`] on this host with a fake `ps` that prints
    /// `names` (or fails with `None`) and a fake `pidof` that prints a pid
    /// only when asked for `pidof_hit`.
    #[cfg(unix)]
    fn run_script(package: &str, names: Option<&[&str]>, pidof_hit: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, body: String| {
            let p = dir.path().join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let ps = match names {
            Some(names) => {
                let quoted: Vec<String> = names.iter().map(|n| format!("'{n}'")).collect();
                format!("printf '%s\\n' {}\n", quoted.join(" "))
            }
            None => "exit 1\n".to_owned(),
        };
        write("ps", ps);
        write(
            "pidof",
            format!(
                "[ \"$1\" = -- ] && shift\n[ \"$1\" = '{pidof_hit}' ] && printf '4242\\n'\nexit 0\n"
            ),
        );
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", RUNNING_SCRIPT, "sh", package, "MARK"])
            .env("PATH", dir.path())
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn running_script_matches_process_names_literally() {
        let names = |n: &[&str]| run_script("com.x", Some(n), "");
        assert_eq!(names(&["system_server", "com.x:remote"]), "running\nMARK");
        assert_eq!(names(&["system_server", "com.x"]), "running\nMARK");
        assert_eq!(
            names(&["system_server", "com.xy", "com.x.y"]),
            "stopped\nMARK"
        );
        // `.` is never a wildcard, nor is any other character.
        assert_eq!(
            names(&["system_server", "comAx", "comXx:remote"]),
            "stopped\nMARK"
        );
        assert_eq!(names(&["system_server", "*", "?"]), "stopped\nMARK");
        assert_eq!(
            run_script("com.x", Some(&["system_server"]), "com.x"),
            "running\nMARK"
        );
        assert_eq!(
            run_script("com.x", Some(&["system_server"]), "com.y"),
            "stopped\nMARK"
        );
        // A process list that can't be read gives no answer.
        assert!(!run_script("com.x", None, "").ends_with("MARK"));
        assert!(!run_script("com.x", Some(&[]), "").ends_with("MARK"));
        // A list without system_server isn't the whole device's.
        assert!(!run_script("com.x", Some(&["sh", "ps"]), "").ends_with("MARK"));
    }

    #[test]
    fn device_paths_in_messages_show_no_bidi_or_control_characters() {
        let text = through_link("/data/user/0/com.y/\u{202e}bd.a\u{7}\u{1b}[2J");
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.contains("com.y/"), "{text:?}");
    }

    #[test]
    fn owner_uid_for_secondary_user_is_computed() {
        assert_eq!(app_uid(0, 10123), 10123);
        assert_eq!(app_uid(10, 10123), 1_010_123);
        assert_eq!(app_uid(999_999, 99_999), 99_999_999_999);
    }

    #[test]
    fn resolve_answers_parse() {
        assert_eq!(
            parse_resolved(b"D\n10123\n/data/user/0/com.x/databases"),
            Some(Resolved::Dir {
                uid: 10123,
                dir: "/data/user/0/com.x/databases".into()
            })
        );
        assert_eq!(
            parse_resolved(b"L\n/data/user/0/com.y/databases/x.db"),
            Some(Resolved::Link("/data/user/0/com.y/databases/x.db".into()))
        );
        for bad in [
            &b""[..],
            b"D\n",
            b"D\nabc\n/x",
            b"D\n10123",
            b"D\n99999999999999999999999\n/x",
            b"X\n1\n/x",
            b"L\n",
            b"D\n10123\n",
        ] {
            assert_eq!(parse_resolved(bad), None, "{bad:?}");
        }
        let mut rng = Rng(0x5eed_0000_dead_beef);
        for _ in 0..2_000 {
            let input: Vec<u8> = (0..rng.below(40))
                .map(|_| [b'D', b'L', b'\n', b'1', b'/', b'x', 0xff][rng.below(7)])
                .collect();
            let _ = parse_resolved(&input);
        }
    }

    /// Runs [`RESOLVE_SCRIPT`] on this host on `path`, with a fake `stat`
    /// that prints 4242 for `-c %u`.
    #[cfg(unix)]
    fn resolve_here(dir: &Path, path: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stat = bin.join("stat");
        std::fs::write(
            &stat,
            "#!/bin/sh\n[ \"$1 $2\" = '-c %u' ] && printf '4242\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&stat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path_var = format!("{}:/usr/bin:/bin", bin.display());
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", RESOLVE_SCRIPT, "sh", path, "MARK"])
            .env("PATH", path_var)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn resolve_script_follows_folder_links_and_reports_file_links() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let real = base.join("victim");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("x.db"), b"x").unwrap();
        let mine = base.join("mine");
        std::fs::create_dir(&mine).unwrap();
        std::fs::write(mine.join("a.db"), b"a").unwrap();
        std::os::unix::fs::symlink(&real, base.join("linked")).unwrap();
        std::os::unix::fs::symlink(real.join("x.db"), mine.join("l.db")).unwrap();
        let p = |q: &Path| q.to_str().unwrap().to_owned();
        assert_eq!(
            resolve_here(&base, &p(&mine.join("a.db"))),
            format!("D\n4242\n{}MARK", p(&mine))
        );
        assert_eq!(
            resolve_here(&base, &p(&base.join("linked").join("x.db"))),
            format!("D\n4242\n{}MARK", p(&real))
        );
        assert_eq!(
            resolve_here(&base, &p(&mine.join("l.db"))),
            format!("L\n{}MARK", p(&real.join("x.db")))
        );
        // A folder that isn't there gives no marker.
        assert!(!resolve_here(&base, &p(&base.join("none").join("a.db"))).ends_with("MARK"));
    }

    #[test]
    fn edit_copy_debug_shows_lengths_only() {
        let copy = DbEditCopy {
            request: 7,
            remote: "/data/data/com.secret/databases/a.db".into(),
            resolved: "/data/user/0/com.secret/databases/a.db".into(),
            owner: DbOwner {
                package: "com.secret".into(),
                user: 0,
            },
            paths: EditPaths {
                work: "/tmp/db-x/work/a.db".into(),
                baseline: "/tmp/db-x/base/a.db".into(),
                values: "/tmp/db-x/values".into(),
            },
            baseline: DbHashes {
                main: "00".into(),
                wal: None,
                journal: None,
            },
            note: Some("note".into()),
        };
        let text = format!("{copy:?}");
        assert!(!text.contains("secret"), "{text}");
        assert!(!text.contains("db-x"), "{text}");
    }

    #[test]
    fn file_sha256_streams_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        let data: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        std::fs::write(&p, &data).unwrap();
        assert_eq!(file_sha256(&p).unwrap(), crate::sha256_hex(&data));
    }
}
