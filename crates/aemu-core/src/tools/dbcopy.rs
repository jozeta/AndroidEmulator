//! The private copy a device database is opened from. The file (and its
//! `-wal`, never the device's `-shm`) is read with `cat` through the access
//! that fits the path, into a fresh folder `<data>/tmp/db-<random>/` that only
//! the owner can read. The copy is what SQLite opens, read-only; the device's
//! file is never touched. Copies are dropped when the database closes, on
//! `CloseAll`, when the device stops, and by a sweep at the next start.

use super::access::DataAccess;
use super::files::{
    FILE_CAT_SCRIPT, bad_path, create_private_dir, fresh_marker, new_private_dir, read_marked,
    strip_marker,
};
use super::{Target, ToolUpdate, target};
use crate::media::safe_file_name;
use crate::state::{SharedCore, not_running, uerr};
use aemu_adb::{AdbError, TransferLimits, validate_remote_path};
use aemu_sdk::UserError;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The most a database copy may take, its `-wal` included.
pub const DB_COPY_CAP: u64 = 256 * 1024 * 1024;
/// A copy folder older than this was left by an app that ended without
/// closing it; it is removed at the next start.
pub(crate) const STALE_DB_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// The copy folders are `db-<16 hex digits>` (`-2`, ... if taken).
const DIR_PREFIX: &str = "db-";
/// The longest the check before a copy may take.
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// The device script that says what is at the path before anything is
/// copied: `$0` is the path, `$1` the marker. It prints `f` when the path is
/// a regular file (else `x`), then what its `-wal` is: `n` none, `f` a
/// regular file, `l` a link, `o` something else. The device's `-shm` is
/// never looked at (SQLite makes its own beside the copy).
const DB_CHECK_SCRIPT: &str = r#"if [ -f "$0" ]; then printf f; else printf x; fi; if [ -L "$0-wal" ]; then printf l; elif [ -f "$0-wal" ]; then printf f; elif [ -e "$0-wal" ]; then printf o; else printf n; fi; printf %s "$1""#;

/// Said when the `-wal` isn't copied.
const WAL_NOT_REGULAR: &str = "Opened without the database's -wal file: it isn't a regular file, so the latest changes may be missing.";
const WAL_FAILED: &str = "Opened without the database's -wal file: it couldn't be copied, so the latest changes may be missing.";

/// One database copy: its private folder goes when this is dropped.
#[derive(Debug)]
pub(crate) struct DbCopy {
    dir: PathBuf,
    file: PathBuf,
}

impl DbCopy {
    /// The copied database file.
    pub(crate) fn file(&self) -> &Path {
        &self.file
    }
}

impl Drop for DbCopy {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            // The sweep at the next start gets it.
            tracing::warn!(error = %e, "could not remove a database copy");
        }
    }
}

/// The folder the copies are made in: `<data>/tmp`.
pub(crate) fn copies_dir(data_root: &Path) -> PathBuf {
    data_root.join("tmp")
}

/// `db-` and 16 hex digits, maybe with `-<n>` after them.
fn is_copy_dir(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(DIR_PREFIX) else {
        return false;
    };
    let (hex, n) = rest.split_once('-').unwrap_or((rest, "1"));
    hex.len() == 16
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
}

/// Removes the copy folders in `dir` last changed more than `max_age` before
/// `now`. Only real folders named like ours are touched; a failure is only
/// logged.
pub(crate) fn sweep_stale_copies(dir: &Path, now: SystemTime, max_age: Duration) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_str().is_some_and(is_copy_dir) {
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
            tracing::warn!(error = %e, "could not remove an old database copy");
        }
    }
}

/// `bytes` as a whole number of MiB or KiB where it is one.
fn size_text(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB && bytes.is_multiple_of(KIB) {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// Why a copy of more than `cap` bytes isn't made.
pub(crate) fn too_big(cap: u64) -> UserError {
    uerr(
        "The database is too big to open",
        format!(
            "Databases up to {} (with their -wal file) can be opened here. Pull the file to look at it with another tool.",
            size_text(cap)
        ),
        "",
    )
}

/// The last part of the device path, as a host file name.
fn file_name_of(remote: &str) -> String {
    safe_file_name(
        remote
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(""),
    )
}

/// How one file's copy failed.
enum Fetch {
    /// Over the room left: nothing is kept.
    TooBig,
    Failed(UserError),
}

/// Copies `remote` into `dest` with `cat` (as `access`), at most `room`
/// bytes. The marker after a successful `cat` must end the stream, or what
/// came is the device's error text and `dest` is removed. Returns the size.
async fn fetch(
    t: &Target,
    access: &DataAccess,
    remote: &str,
    dest: &Path,
    room: u64,
    name: &str,
) -> Result<u64, Fetch> {
    let marker = fresh_marker();
    let argv = access.wrap(&["sh", "-c", FILE_CAT_SCRIPT, remote, &marker]);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let limits = TransferLimits {
        max_bytes: room.saturating_add(marker.len() as u64),
        min_free: TransferLimits::DEFAULT.min_free,
    };
    let written = t
        .adb
        .exec_out_to_file_counted(&t.serial, &args, dest, limits, &t.progress)
        .await
        .map_err(|e| match e {
            AdbError::TooLarge { .. } => Fetch::TooBig,
            e => Fetch::Failed(copy_error(name, &e)),
        })?;
    strip_marker(dest, &marker).map_err(|e| {
        Fetch::Failed(UserError {
            title: format!("Couldn't open {name} as a database"),
            ..e
        })
    })?;
    Ok(written.saturating_sub(marker.len() as u64))
}

fn copy_error(name: &str, e: &AdbError) -> UserError {
    let next = match e {
        AdbError::DiskLow { .. } => "Free some disk space and try again.",
        AdbError::FreeSpaceUnknown => {
            "The free disk space couldn't be read, so nothing was copied. Check the disk and try again."
        }
        _ => "Check that the file still exists on the device and try again.",
    };
    uerr(
        format!("Couldn't copy {name} from the device"),
        next,
        e.to_string(),
    )
}

/// Asks the device what `remote` and its `-wal` are: whether the path is a
/// regular file, and the `-wal`'s letter (see [`DB_CHECK_SCRIPT`]).
async fn check(
    t: &Target,
    access: &DataAccess,
    remote: &str,
    name: &str,
) -> Result<(bool, u8), UserError> {
    let marker = fresh_marker();
    let argv = access.wrap(&["sh", "-c", DB_CHECK_SCRIPT, remote, &marker]);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let failed = |details: String| {
        uerr(
            format!("Couldn't open {name} as a database"),
            "Check that the file still exists on the device and may be read, then try again.",
            details,
        )
    };
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &args, 2 + marker.len(), CHECK_TIMEOUT)
        .await
        .map_err(|e| failed(e.to_string()))?;
    match read_marked(out.bytes, &marker).as_deref() {
        Some(&[main, wal]) if matches!(main, b'f' | b'x') && b"nflo".contains(&wal) => {
            Ok((main == b'f', wal))
        }
        // A refusal (`run-as` on an app that isn't debuggable) prints its
        // error instead of the answer; none of it is shown.
        _ => Err(failed(String::new())),
    }
}

/// Copies `remote` (and its `-wal`) into a new private folder in `root`, at
/// most `cap` bytes in all. Returns the copy and a note when the `-wal` was
/// left out.
pub(crate) async fn copy_database(
    t: &Target,
    remote: &str,
    root: &Path,
    cap: u64,
) -> Result<(DbCopy, Option<String>), UserError> {
    let name = file_name_of(remote);
    let access = DataAccess::for_path(t, remote);
    let (regular, wal) = check(t, &access, remote, &name).await?;
    if !regular {
        return Err(uerr(
            format!("{name} can't be opened as a database"),
            "Only a regular file can be opened as a database.",
            "",
        ));
    }
    let save_failed = |e: std::io::Error| {
        uerr(
            "Couldn't make a private copy of the database",
            "Check that the app's data folder is writable.",
            e.to_string(),
        )
    };
    match create_private_dir(root) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(save_failed(e)),
    }
    let dir =
        new_private_dir(root, &format!("{DIR_PREFIX}{}", fresh_marker())).map_err(save_failed)?;
    // From here on, any way out but success removes the folder.
    let copy = DbCopy {
        file: dir.join(&name),
        dir,
    };
    let size = match fetch(t, &access, remote, &copy.file, cap, &name).await {
        Ok(n) => n,
        Err(Fetch::TooBig) => return Err(too_big(cap)),
        Err(Fetch::Failed(e)) => return Err(e),
    };
    let note = match wal {
        b'n' => None,
        b'f' => {
            // Beside the copy under the same name, where SQLite looks for it.
            let mut wal_name = copy.file.as_os_str().to_owned();
            wal_name.push("-wal");
            let wal_path = PathBuf::from(wal_name);
            let room = cap.saturating_sub(size);
            let remote_wal = format!("{remote}-wal");
            match fetch(t, &access, &remote_wal, &wal_path, room, &name).await {
                Ok(_) => None,
                // The file and its -wal together are over the limit.
                Err(Fetch::TooBig) => return Err(too_big(cap)),
                Err(Fetch::Failed(_)) => {
                    let _ = std::fs::remove_file(&wal_path);
                    Some(WAL_FAILED.to_owned())
                }
            }
        }
        _ => Some(WAL_NOT_REGULAR.to_owned()),
    };
    Ok((copy, note))
}

/// `PullDatabase`: copies the database and keeps the copy with the device.
pub(crate) async fn pull_database(
    core: &SharedCore,
    id: &str,
    remote: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(remote).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let root = copies_dir(&core.paths.root);
    let (copy, note) = copy_database(&t, remote, &root, DB_COPY_CAP).await?;
    let local = copy.file().to_path_buf();
    // A device that stopped meanwhile keeps no copy: it is deleted here,
    // after the lock is let go.
    let left = {
        let mut live = core.live();
        match live.get_mut(id) {
            Some(l) => {
                l.db_copies.push(copy);
                None
            }
            None => Some(copy),
        }
    };
    if left.is_some() {
        drop(left);
        return Err(not_running(id));
    }
    let mut out = vec![ToolUpdate::DatabaseCopy {
        remote: remote.to_owned(),
        local,
    }];
    out.extend(note.map(ToolUpdate::Done));
    Ok(out)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use aemu_adb::Adb;
    use aemu_avd::DeviceKind;
    use aemu_testkit::scripts::{AdbRule, argv, scripted_adb};

    /// Prints the marker (the last argument) like the real device scripts.
    const PRINT_MARKER: &str = r#"for a; do :; done; eval "printf %s $a""#;

    fn check_rule(answer: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'sh' '-c' 'if [ -f\"*", answer).then(PRINT_MARKER)
    }

    fn cat_rule(glob: &str, shell: &str) -> AdbRule {
        AdbRule::ok(glob, "").then(shell)
    }

    fn target_with(dir: &Path, rules: &[AdbRule]) -> (Target, PathBuf) {
        let (bin, log) = scripted_adb(dir, rules);
        let t = Target {
            adb: Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind: DeviceKind::Research,
            root: true,
            generation: 0,
            progress: Default::default(),
        };
        (t, log)
    }

    fn copy_dirs(root: &Path) -> Vec<String> {
        std::fs::read_dir(root)
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn the_copy_limit_is_256_mib_and_named() {
        assert_eq!(DB_COPY_CAP, 256 * 1024 * 1024);
        let e = too_big(DB_COPY_CAP);
        assert!(e.next_step.contains("256 MiB"), "{e:?}");
    }

    #[tokio::test]
    async fn oversize_copy_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &[
                check_rule("fn"),
                cat_rule("*\"'cat --\"*", "head -c 3145728 /dev/zero"),
            ],
        );
        let e = copy_database(&t, "/sdcard/big.db", &root, 2 * 1024 * 1024)
            .await
            .expect_err("over the limit");
        assert!(e.next_step.contains("2 MiB"), "{e:?}");
        assert_eq!(copy_dirs(&root), Vec::<String>::new(), "nothing is left");
    }

    #[tokio::test]
    async fn the_wal_counts_toward_the_limit_and_the_shm_is_never_read() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(
            tmp.path(),
            &[
                check_rule("ff"),
                cat_rule(
                    "*\"a.db-wal'\"*",
                    &format!("head -c 1572864 /dev/zero; {PRINT_MARKER}"),
                ),
                cat_rule(
                    "*\"'cat --\"*",
                    &format!("head -c 1048576 /dev/zero; {PRINT_MARKER}"),
                ),
            ],
        );
        let e = copy_database(&t, "/sdcard/a.db", &root, 2 * 1024 * 1024)
            .await
            .expect_err("db and wal together are over the limit");
        assert!(e.next_step.contains("2 MiB"), "{e:?}");
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
        let text = argv(&log).join(" ");
        assert!(text.contains("/sdcard/a.db-wal"), "{text}");
        assert!(!text.contains("-shm"), "{text}");
    }

    #[tokio::test]
    async fn a_wal_that_is_not_a_regular_file_is_left_out_with_a_note() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(
            tmp.path(),
            &[
                check_rule("fl"),
                cat_rule("*\"'cat --\"*", &format!("printf data; {PRINT_MARKER}")),
            ],
        );
        let (copy, note) = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP)
            .await
            .expect("copied");
        assert_eq!(std::fs::read(copy.file()).unwrap(), b"data");
        assert!(note.is_some_and(|n| n.contains("-wal")));
        let wal = copy.file().with_file_name("a.db-wal");
        assert!(!wal.exists());
        assert!(!argv(&log).join(" ").contains("a.db-wal' "));
        let dir = copy.file().parent().unwrap().to_path_buf();
        drop(copy);
        assert!(!dir.exists(), "dropping the copy removes its folder");
    }

    #[tokio::test]
    async fn the_wal_is_copied_beside_the_file_with_the_same_stem() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &[
                check_rule("ff"),
                cat_rule("*\"a.db-wal'\"*", &format!("printf wal; {PRINT_MARKER}")),
                cat_rule("*\"'cat --\"*", &format!("printf main; {PRINT_MARKER}")),
            ],
        );
        let (copy, note) = copy_database(&t, "/data/data/com.x/databases/a.db", &root, DB_COPY_CAP)
            .await
            .expect("copied");
        assert_eq!(note, None);
        assert_eq!(copy.file().file_name().unwrap(), "a.db");
        assert_eq!(std::fs::read(copy.file()).unwrap(), b"main");
        let wal = copy.file().with_file_name("a.db-wal");
        assert_eq!(std::fs::read(wal).unwrap(), b"wal");
    }

    #[tokio::test]
    async fn a_path_that_is_not_a_regular_file_is_refused_before_any_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(tmp.path(), &[check_rule("xn")]);
        let e = copy_database(&t, "/sdcard/dir", &root, DB_COPY_CAP)
            .await
            .expect_err("not a file");
        assert!(e.title.contains("dir"), "{e:?}");
        assert!(!argv(&log).join(" ").contains("cat --"));
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
    }

    #[test]
    fn stale_copy_folders_are_swept() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ours = ["db-0123456789abcdef", "db-0123456789abcdef-2"];
        for name in ours
            .iter()
            .chain(&["db-x", "db-0123456789abcdeg", "dbx", "kept"])
        {
            std::fs::create_dir(d.join(name)).unwrap();
        }
        std::fs::write(d.join(ours[0]).join("a.db"), b"x").unwrap();
        // A file with the name is not a folder of ours.
        std::fs::write(d.join("db-fedcba9876543210"), b"x").unwrap();
        let names = || {
            let mut v = copy_dirs(d);
            v.sort();
            v
        };
        let all = names();
        // Fresh folders may belong to a database that is open.
        sweep_stale_copies(d, SystemTime::now(), STALE_DB_AGE);
        assert_eq!(names(), all);
        let later = SystemTime::now() + 2 * STALE_DB_AGE;
        sweep_stale_copies(d, later, STALE_DB_AGE);
        assert_eq!(
            names(),
            [
                "db-0123456789abcdeg",
                "db-fedcba9876543210",
                "db-x",
                "dbx",
                "kept"
            ]
        );
        sweep_stale_copies(&d.join("missing"), later, STALE_DB_AGE);
    }
}
