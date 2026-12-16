//! The private copy a device database is opened from. The file (and its
//! `-wal`, never the device's `-shm`) is read through the access that fits
//! the path by one device script each, which checks that it is a regular
//! file and `cat`s it in the same run, into a fresh folder
//! `<data>/tmp/db-<random>/` that only the owner can read; a read that gets
//! no data for [`DB_IDLE`] is given up. The copy is what SQLite opens, read-only; the device's
//! file is never touched. Copies are dropped when the database closes, on
//! `CloseAll`, when the device stops, and by a sweep at the next start.

use super::access::DataAccess;
use super::files::{bad_path, create_private_dir, fresh_marker, new_private_dir, strip_marker};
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
/// A copy that gets no data for this long is given up (a device or an app
/// that holds the stream open without sending).
const DB_IDLE: Duration = Duration::from_secs(30);

/// The device script that reads the database file, checking and reading in
/// one go so nothing can change between the two: `$1` is the path, `$2` the
/// marker printed after a successful `cat`, `$3` the one printed (alone)
/// when the path isn't a regular file (`$0` is the placeholder `sh`).
const DB_MAIN_SCRIPT: &str =
    r#"if [ -f "$1" ]; then cat -- "$1" && printf %s "$2"; else printf %s "$3"; fi"#;

/// The device script that reads the `-wal` (`$1`, its full path): `$2` ends
/// a successful `cat`, `$3` alone says it isn't a regular file (a link
/// included), `$4` alone that there is none (`$0` is the placeholder `sh`). The device's `-shm` is never
/// read (SQLite makes its own beside the copy).
const DB_WAL_SCRIPT: &str = r#"if [ -L "$1" ]; then printf %s "$3"; elif [ -f "$1" ]; then cat -- "$1" && printf %s "$2"; elif [ -e "$1" ]; then printf %s "$3"; else printf %s "$4"; fi"#;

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
        match std::fs::remove_dir_all(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            #[cfg(windows)]
            Err(e) if is_sharing_violation(&e) => {
                // Not on the command loop: a thread waits the file out.
                let dir = std::mem::take(&mut self.dir);
                std::thread::spawn(move || {
                    if let Err(e) = remove_with_retry(
                        &dir,
                        |d| std::fs::remove_dir_all(d),
                        REMOVE_TRIES,
                        REMOVE_PAUSE,
                    ) && e.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(error = %e, "could not remove a database copy");
                    }
                });
            }
            Err(e) => {
                // The sweep at the next start gets it.
                tracing::warn!(error = %e, "could not remove a database copy");
            }
            Ok(()) => {}
        }
    }
}

/// How often (and how long in all, about a second) a folder removal is tried
/// again on Windows when another program still holds a file (SQLite just
/// closed it, or a virus scanner reads it).
#[cfg(windows)]
const REMOVE_TRIES: u32 = 10;
#[cfg(windows)]
const REMOVE_PAUSE: Duration = Duration::from_millis(100);

/// Whether `e` is a Windows sharing (32) or lock (33) violation: another
/// program still holds a file, which clears by itself. Nothing else is tried
/// again.
#[cfg(any(windows, test))]
fn is_sharing_violation(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32 | 33))
}

/// Removes `dir` with `remove`, trying again (after `pause`) up to `tries`
/// times while the error says it is in use. Any other error, and the last
/// one, is returned.
#[cfg(any(windows, test))]
fn remove_with_retry(
    dir: &Path,
    mut remove: impl FnMut(&Path) -> std::io::Result<()>,
    tries: u32,
    pause: Duration,
) -> std::io::Result<()> {
    let mut left = tries.max(1);
    loop {
        match remove(dir) {
            Err(e) if is_sharing_violation(&e) && left > 1 => {
                left -= 1;
                std::thread::sleep(pause);
            }
            other => return other,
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

/// The `exec-out` arguments of a part's script (see [`DB_MAIN_SCRIPT`],
/// [`DB_WAL_SCRIPT`]); the main file's script has no `missing` marker.
fn fetch_args<'a>(
    part: Part,
    remote: &'a str,
    ok: &'a str,
    not_regular: &'a str,
    missing: &'a str,
) -> Vec<&'a str> {
    let mut call = vec!["sh", "-c"];
    match part {
        Part::Main => call.extend([DB_MAIN_SCRIPT, "sh", remote, ok, not_regular]),
        Part::Wal => call.extend([DB_WAL_SCRIPT, "sh", remote, ok, not_regular, missing]),
    }
    call
}

/// How one file's copy ended, when it didn't succeed.
enum Fetch {
    /// Over the room left: nothing is kept.
    TooBig,
    /// The device said the path isn't a regular file.
    NotRegular,
    /// The device said there is no such file (asked only for the `-wal`).
    Missing,
    Failed(UserError),
}

/// Which file a fetch reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Main,
    Wal,
}

/// Runs the part's script (see [`DB_MAIN_SCRIPT`], [`DB_WAL_SCRIPT`]) on `remote` as
/// `access` into `dest`, at most `room` bytes, giving up after `idle`
/// without data. The success marker must end the stream, or what came is
/// the device's error text; a stream that is exactly one of the other
/// markers is that answer. `dest` is removed unless the copy succeeded.
/// Returns the size.
#[allow(clippy::too_many_arguments)]
async fn fetch(
    t: &Target,
    access: &DataAccess,
    part: Part,
    remote: &str,
    dest: &Path,
    room: u64,
    idle: Duration,
    name: &str,
) -> Result<u64, Fetch> {
    let (ok, not_regular, missing) = (fresh_marker(), fresh_marker(), fresh_marker());
    let call = fetch_args(part, remote, &ok, &not_regular, &missing);
    let argv = access.wrap(&call);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let limits = TransferLimits {
        max_bytes: room.saturating_add(ok.len() as u64),
        min_free: TransferLimits::DEFAULT.min_free,
        idle: Some(idle),
    };
    let written = t
        .adb
        .exec_out_to_file_counted(&t.serial, &args, dest, limits, &t.progress)
        .await
        .map_err(|e| match e {
            AdbError::TooLarge { .. } => Fetch::TooBig,
            e => Fetch::Failed(copy_error(name, &e)),
        })?;
    // The other answers are short: only a file of exactly that size is read.
    let answer = |marker: &str| {
        written == marker.len() as u64 && std::fs::read(dest).is_ok_and(|b| b == marker.as_bytes())
    };
    let other = if answer(&not_regular) {
        Some(Fetch::NotRegular)
    } else if part == Part::Wal && answer(&missing) {
        Some(Fetch::Missing)
    } else {
        None
    };
    if let Some(other) = other {
        let _ = std::fs::remove_file(dest);
        return Err(other);
    }
    strip_marker(dest, &ok).map_err(|e| {
        Fetch::Failed(UserError {
            title: format!("Couldn't open {name} as a database"),
            ..e
        })
    })?;
    Ok(written.saturating_sub(ok.len() as u64))
}

fn copy_error(name: &str, e: &AdbError) -> UserError {
    let next = match e {
        AdbError::DiskLow { .. } => "Free some disk space and try again.",
        AdbError::FreeSpaceUnknown => {
            "The free disk space couldn't be read, so nothing was copied. Check the disk and try again."
        }
        AdbError::Stalled => {
            "The device stopped sending data, so the copy was given up. Try again, or restart the device."
        }
        _ => "Check that the file still exists on the device and try again.",
    };
    uerr(
        format!("Couldn't copy {name} from the device"),
        next,
        e.to_string(),
    )
}

/// Copies `remote` (and its `-wal`) into a new private folder in `root`, at
/// most `cap` bytes in all, each read given up after `idle` without data.
/// Returns the copy and a note when the `-wal` was left out.
pub(crate) async fn copy_database(
    t: &Target,
    remote: &str,
    root: &Path,
    cap: u64,
    idle: Duration,
) -> Result<(DbCopy, Option<String>), UserError> {
    let name = file_name_of(remote);
    let access = DataAccess::for_path(t, remote);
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
    let fetched = fetch(t, &access, Part::Main, remote, &copy.file, cap, idle, &name).await;
    let size = match fetched {
        Ok(n) => n,
        Err(Fetch::TooBig) => return Err(too_big(cap)),
        Err(Fetch::NotRegular | Fetch::Missing) => {
            return Err(uerr(
                format!("{name} can't be opened as a database"),
                "Only a regular file can be opened as a database.",
                "",
            ));
        }
        Err(Fetch::Failed(e)) => return Err(e),
    };
    // Beside the copy under the same name, where SQLite looks for it.
    let mut wal_name = copy.file.as_os_str().to_owned();
    wal_name.push("-wal");
    let wal_path = PathBuf::from(wal_name);
    let room = cap.saturating_sub(size);
    let remote_wal = format!("{remote}-wal");
    let wal = fetch(
        t,
        &access,
        Part::Wal,
        &remote_wal,
        &wal_path,
        room,
        idle,
        &name,
    )
    .await;
    let note = match wal {
        Ok(_) | Err(Fetch::Missing) => None,
        // The file and its -wal together are over the limit.
        Err(Fetch::TooBig) => return Err(too_big(cap)),
        Err(Fetch::NotRegular) => Some(WAL_NOT_REGULAR.to_owned()),
        Err(Fetch::Failed(_)) => {
            let _ = std::fs::remove_file(&wal_path);
            Some(WAL_FAILED.to_owned())
        }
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
    let (copy, note) = copy_database(&t, remote, &root, DB_COPY_CAP, DB_IDLE).await?;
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

    /// Prints the argument `k` places from the end (0: the last), like the
    /// device scripts print one of their markers.
    fn print_arg(k: usize) -> String {
        format!(r#"n=$(($# - {k})); eval "a=\${{$n}}"; eval "printf %s $a""#)
    }

    /// The main file's script: its markers are `ok` (1 from the end) and
    /// `not a regular file` (last).
    fn main_rule(shell: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'sh' '-c' 'if [ -f\"*", "").then(shell)
    }

    /// The `-wal`'s script: `ok` (2 from the end), `not a regular file` (1)
    /// and `none` (last).
    fn wal_rule(shell: &str) -> AdbRule {
        AdbRule::ok("*exec-out*\"'sh' '-c' 'if [ -L\"*", "").then(shell)
    }

    fn main_ok(body: &str) -> AdbRule {
        main_rule(&format!("{body}; {}", print_arg(1)))
    }

    fn wal_ok(body: &str) -> AdbRule {
        wal_rule(&format!("{body}; {}", print_arg(2)))
    }

    fn no_wal() -> AdbRule {
        wal_rule(&print_arg(0))
    }

    const IDLE: Duration = Duration::from_secs(30);

    /// The scripts take a placeholder `sh` as `$0` and their values from
    /// `$1` on, like every device script.
    #[test]
    fn the_copy_scripts_take_their_values_from_one_on() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("a.db");
        std::fs::write(&db, "DATA").unwrap();
        let db = db.to_str().unwrap();
        let wal = format!("{db}-wal");
        let run = |args: &[&str]| {
            assert_eq!(&args[..2], ["sh", "-c"], "{args:?}");
            assert_eq!(args[3], "sh", "{args:?}");
            assert!(!args[2].contains("$0"), "{}", args[2]);
            let out = std::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(run(&fetch_args(Part::Main, db, "OK", "NR", "MS")), "DATAOK");
        assert_eq!(run(&fetch_args(Part::Wal, &wal, "OK", "NR", "MS")), "MS");
        let folder = dir.path().to_str().unwrap();
        assert_eq!(run(&fetch_args(Part::Main, folder, "OK", "NR", "MS")), "NR");
        assert_eq!(run(&fetch_args(Part::Wal, folder, "OK", "NR", "MS")), "NR");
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

    fn exec_outs(log: &Path) -> usize {
        argv(log).iter().filter(|a| *a == "exec-out").count()
    }

    #[test]
    fn the_copy_limit_is_256_mib_and_named() {
        assert_eq!(DB_COPY_CAP, 256 * 1024 * 1024);
        let e = too_big(DB_COPY_CAP);
        assert!(e.next_step.contains("256 MiB"), "{e:?}");
        assert_eq!(DB_IDLE, Duration::from_secs(30));
    }

    #[tokio::test]
    async fn oversize_copy_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(tmp.path(), &[main_rule("head -c 3145728 /dev/zero")]);
        let e = copy_database(&t, "/sdcard/big.db", &root, 2 * 1024 * 1024, IDLE)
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
                wal_ok("head -c 1572864 /dev/zero"),
                main_ok("head -c 1048576 /dev/zero"),
            ],
        );
        let e = copy_database(&t, "/sdcard/a.db", &root, 2 * 1024 * 1024, IDLE)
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
        let (t, _) = target_with(
            tmp.path(),
            &[wal_rule(&print_arg(1)), main_ok("printf data")],
        );
        let (copy, note) = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP, IDLE)
            .await
            .expect("copied");
        assert_eq!(std::fs::read(copy.file()).unwrap(), b"data");
        assert_eq!(note.as_deref(), Some(WAL_NOT_REGULAR));
        assert!(!copy.file().with_file_name("a.db-wal").exists());
        let dir = copy.file().parent().unwrap().to_path_buf();
        drop(copy);
        assert!(!dir.exists(), "dropping the copy removes its folder");
    }

    #[tokio::test]
    async fn a_wal_that_fails_to_copy_is_left_out_with_a_note() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(
            tmp.path(),
            &[
                wal_rule("printf 'cat: Permission denied'"),
                main_ok("printf data"),
            ],
        );
        let (copy, note) = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP, IDLE)
            .await
            .expect("copied");
        assert_eq!(note.as_deref(), Some(WAL_FAILED));
        assert!(!copy.file().with_file_name("a.db-wal").exists());
    }

    #[tokio::test]
    async fn each_file_is_checked_and_read_by_one_script() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(tmp.path(), &[wal_ok("printf wal"), main_ok("printf main")]);
        let remote = "/data/data/com.x/databases/a.db";
        let (copy, note) = copy_database(&t, remote, &root, DB_COPY_CAP, IDLE)
            .await
            .expect("copied");
        assert_eq!(note, None);
        assert_eq!(copy.file().file_name().unwrap(), "a.db");
        assert_eq!(std::fs::read(copy.file()).unwrap(), b"main");
        let wal = copy.file().with_file_name("a.db-wal");
        assert_eq!(std::fs::read(wal).unwrap(), b"wal");
        // No separate check before the reads: one call per file.
        assert_eq!(exec_outs(&log), 2, "{:?}", argv(&log));
    }

    #[tokio::test]
    async fn no_wal_on_the_device_means_none_here() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(tmp.path(), &[no_wal(), main_ok("printf main")]);
        let (copy, note) = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP, IDLE)
            .await
            .expect("copied");
        assert_eq!(note, None);
        assert!(!copy.file().with_file_name("a.db-wal").exists());
    }

    #[tokio::test]
    async fn a_path_that_is_not_a_regular_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, log) = target_with(tmp.path(), &[main_rule(&print_arg(0))]);
        let e = copy_database(&t, "/sdcard/dir", &root, DB_COPY_CAP, IDLE)
            .await
            .expect_err("not a file");
        assert!(e.title.contains("dir"), "{e:?}");
        assert!(e.next_step.contains("regular file"), "{e:?}");
        assert_eq!(exec_outs(&log), 1, "the -wal isn't asked for");
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_device_that_stops_sending_is_given_up() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tmp");
        let (t, _) = target_with(tmp.path(), &[main_rule("printf SQLite; sleep 10")]);
        let started = std::time::Instant::now();
        let idle = Duration::from_millis(300);
        let e = copy_database(&t, "/sdcard/a.db", &root, DB_COPY_CAP, idle)
            .await
            .expect_err("stalled");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(e.details.contains("stopped sending data"), "{e:?}");
        assert_eq!(copy_dirs(&root), Vec::<String>::new());
    }

    #[test]
    fn disconnect_hands_the_copies_back_to_delete_outside_the_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("db-0123456789abcdef");
        std::fs::create_dir(&dir).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut live = crate::state::Live::new(crate::RunState::Running, "Phone".into(), tx);
        live.db_copies.push(DbCopy {
            file: dir.join("a.db"),
            dir: dir.clone(),
        });
        let copies = live.disconnect();
        assert!(live.db_copies.is_empty());
        assert!(
            dir.exists(),
            "nothing is deleted while the caller holds the lock"
        );
        drop(copies);
        assert!(!dir.exists(), "dropping what came back deletes it");
    }

    #[test]
    fn delete_retries_on_sharing_violation() {
        let busy = || std::io::Error::from_raw_os_error(32);
        let mut calls = 0;
        let r = remove_with_retry(
            Path::new("x"),
            |_| {
                calls += 1;
                if calls <= 2 { Err(busy()) } else { Ok(()) }
            },
            5,
            Duration::ZERO,
        );
        assert!(r.is_ok());
        assert_eq!(calls, 3);
        // Gives up after the last try and returns that error.
        let mut calls = 0;
        let r = remove_with_retry(
            Path::new("x"),
            |_| {
                calls += 1;
                Err(busy())
            },
            3,
            Duration::ZERO,
        );
        assert!(r.is_err());
        assert_eq!(calls, 3);
        // Other errors (a denied access too) fail at once, without a pause.
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied,
        ] {
            let mut calls = 0;
            let start = std::time::Instant::now();
            let r = remove_with_retry(
                Path::new("x"),
                |_| {
                    calls += 1;
                    Err(std::io::Error::from(kind))
                },
                5,
                Duration::from_secs(30),
            );
            assert!(r.is_err());
            assert_eq!(calls, 1, "{kind:?}");
            assert!(start.elapsed() < Duration::from_secs(5), "{kind:?} slept");
        }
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
