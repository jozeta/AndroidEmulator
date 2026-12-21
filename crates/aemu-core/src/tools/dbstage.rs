//! Moving large database files between this computer and the device
//! (decisions 11 and 12 of the SQLite editor plan), never holding a whole
//! file in memory.
//!
//! - **Staging** ([`stage_file`]): a file is put into a fresh owner-only
//!   staging folder `aemu-edit-<16 hex>`: as root (and as the shell user)
//!   by `adb push` into `/data/local/tmp/`; through `run-as` by `exec-in` in
//!   [`EXEC_IN_CAP`] (4 MiB) chunks into the app's own `cache/`, the first
//!   with [`STAGE_SCRIPT`] and the rest appended with [`APPEND_SCRIPT`],
//!   since the shell's `/data/local/tmp` can't be read by the app's user.
//!   Each appended chunk touches its folder and the other live ones (a
//!   restore's earlier parts), and a restore touches its staged parts'
//!   folders after each part ([`touch_staging`]), so the sweeps' hour-old
//!   rule never takes a folder still in use. Either way the staged file's SHA-256 on the device must equal the host
//!   file's, hashed here in 1 MiB reads; `exec-in` and `push` prove nothing.
//!   The folder is removed on every way out but success, and then by the
//!   caller ([`Staged::remove`], or the guard when it is dropped).
//! - **Backups** ([`backup_database`]): each present part of the device's
//!   database (main, `-wal`, `-journal`) is streamed into a
//!   [`DbBackupDraft`]'s owner-only temporary file by the edit copy's pinned
//!   read, which checks the resolved folder, the link and the owner uid in
//!   the same device run that reads; the draft is then committed as one
//!   record. A record over the byte cap refuses with [`BACKUP_TOO_BIG`].
//!
//! Device output is hostile: only markers and hashes are read. Every device
//! command is one quoted line, each path its own argument. Nothing here logs
//! a path or content.
#![deny(clippy::indexing_slicing)]

use super::access::DataAccess;
use super::dbcopy::{DB_COPY_CAP, DB_IDLE, Fetch, Part, Read, fetch};
use super::files::name_for_text;
use super::save::{
    IO_TIMEOUT, MKDIR_SCRIPT, SMALL_OUTPUT_CAP, SMALL_TIMEOUT, STAGE_SCRIPT, STAGING_PREFIX,
    Staging, Step, device_sha, step, step_error,
};
use super::{Target, fresh_marker};
use crate::filebackup::{
    BACKUP_TOO_BIG, BackupInfo, BackupStore, DbPart, PruneNote, sha256_stream,
};
use crate::state::uerr;
use aemu_adb::{EXEC_IN_CAP, validate_remote_path};
use aemu_sdk::UserError;
use std::fmt;
use std::io;
use std::path::Path;
use tokio::io::AsyncReadExt;

/// Appends stdin to the staging copy `$1` (run through `exec-in` for every
/// chunk after the first), then touches its folder and the other live
/// staging folders `$2`... (never making one): appending changes only the
/// file, and a sweep removes a folder untouched for an hour, so a staging
/// that runs long keeps every folder it still needs fresh. It runs as the
/// folders' owner (`run-as`).
pub(crate) const APPEND_SCRIPT: &str =
    r#"umask 077; cat >> "$1" || exit; d=${1%/*}; shift; touch -c -- "$d" "$@""#;
/// Touches the staging folders `$2`... (never making one), then prints the
/// marker `$1`: run as their owner between a restore's parts, so a folder
/// still in use never looks like an hour-old leftover to a sweep.
pub(crate) const TOUCH_SCRIPT: &str = r#"m=$1; shift; touch -c -- "$@"; printf %s "$m""#;

/// The SHA-256 of the file at `path` (lower-case hex), read in 1 MiB
/// pieces.
pub(crate) fn sha256_file(path: &Path) -> io::Result<String> {
    sha256_stream(std::fs::File::open(path)?).map(|(_, sha)| sha)
}

/// A file staged on the device, its SHA-256 checked: its staging folder is
/// removed by [`Staged::remove`], or by a spawned removal when this is
/// dropped first.
pub(crate) struct Staged {
    path: String,
    sha256: String,
    staging: Staging,
}

impl fmt::Debug for Staged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Staged")
            .field("path_len", &self.path.len())
            .finish_non_exhaustive()
    }
}

impl Staged {
    /// The staged file on the device.
    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    /// The SHA-256 the staged file was verified to have (the host file's
    /// when it was sent): what the write into place is checked against.
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Removes the staging folder now.
    pub(crate) async fn remove(self) {
        self.staging.remove().await;
    }

    /// The staging folder.
    pub(crate) fn dir(&self) -> &str {
        self.path.rsplit_once('/').map_or("", |(dir, _)| dir)
    }
}

/// Touches the staging folders `dirs` on the device as `access` (their
/// owner; see [`TOUCH_SCRIPT`]). A failure is only logged: the sweep's age
/// rule is a second line, and every write checks its staged file anyway.
pub(crate) async fn touch_staging(t: &Target, access: &DataAccess, dirs: &[&str]) {
    if dirs.is_empty() {
        return;
    }
    let marker = fresh_marker();
    let mut words = vec!["sh", "-c", TOUCH_SCRIPT, "sh", marker.as_str()];
    words.extend_from_slice(dirs);
    match step(t, access, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await {
        Step::Done(_) => {}
        _ => tracing::info!("the live staging folders couldn't be touched"),
    }
}

/// Whether `dir` is a staging folder for `access`: `aemu-edit-<16 hex>`
/// directly in `/data/local/tmp`, or, for `run-as`, in that app's
/// `/data/data/<pkg>/cache` (only such a folder is ever removed here).
fn staging_dir_ok(access: &DataAccess, dir: &str) -> bool {
    let Some((parent, last)) = dir.rsplit_once('/') else {
        return false;
    };
    let hex_ok = last
        .strip_prefix(STAGING_PREFIX)
        .is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    let parent_ok = match access {
        DataAccess::RunAs(package) => parent == format!("/data/data/{package}/cache"),
        DataAccess::Root | DataAccess::Shell | DataAccess::ShellUser => parent == "/data/local/tmp",
    };
    hex_ok && parent_ok
}

/// Stages the host file `local` as `<dir>/<name>` on the device (decision
/// 11): `dir` is made new (`mkdir` fails on an existing name), the file is
/// sent (`adb push` as root or the shell user, else `exec-in` in 4 MiB
/// chunks through `run-as`; each appended chunk touches `dir` and the
/// other live staging folders in `fresh`, see [`APPEND_SCRIPT`]), and its
/// SHA-256 there must equal the host file's. A file over [`DB_COPY_CAP`] (256 MiB) is refused before anything
/// reaches the device. On any failure the folder is removed and the error is a short
/// plain text; on success the folder is the returned [`Staged`]'s to remove.
pub(crate) async fn stage_file(
    t: &Target,
    access: &DataAccess,
    local: &Path,
    dir: &str,
    name: &str,
    fresh: &[&str],
) -> Result<Staged, String> {
    let name_ok = !name.is_empty() && name != "." && name != ".." && !name.contains('/');
    let staged = format!("{dir}/{name}");
    if !name_ok || !staging_dir_ok(access, dir) || validate_remote_path(&staged).is_err() {
        return Err("Not a staging path".to_owned());
    }
    let len = std::fs::metadata(local)
        .map_err(|e| format!("The file to send couldn't be read: {}", e.kind()))?
        .len();
    if len > DB_COPY_CAP {
        return Err("The file is too big to send (over 256 MiB).".to_owned());
    }
    let want = {
        let local = local.to_path_buf();
        tokio::task::spawn_blocking(move || sha256_file(&local))
            .await
            .map_err(|_| "The file to send couldn't be read.".to_owned())?
            .map_err(|e| format!("The file to send couldn't be read: {}", e.kind()))?
    };
    // Armed before the folder is made: a lost answer still removes it.
    let staging = Staging::new(t, access, dir);
    match send(t, access, local, dir, &staged, &want, fresh).await {
        Ok(()) => Ok(Staged {
            path: staged,
            sha256: want,
            staging,
        }),
        Err(e) => {
            staging.remove().await;
            Err(e)
        }
    }
}

/// The steps of [`stage_file`] after the checks: the folder, the bytes, the
/// hash.
async fn send(
    t: &Target,
    access: &DataAccess,
    local: &Path,
    dir: &str,
    staged: &str,
    want: &str,
    fresh: &[&str],
) -> Result<(), String> {
    let marker = fresh_marker();
    let words = ["sh", "-c", MKDIR_SCRIPT, "sh", dir, marker.as_str()];
    match step(t, access, &words, &marker, SMALL_OUTPUT_CAP, SMALL_TIMEOUT).await {
        Step::Done(_) => {}
        other => {
            return Err(format!(
                "The folder for the copy couldn't be made on the device: {}",
                step_error(other)
            ));
        }
    }
    match access {
        DataAccess::Root | DataAccess::Shell => t
            .adb
            .push(&t.serial, local, staged)
            .await
            .map_err(|e| format!("The copy couldn't be sent to the device: {e}"))?,
        DataAccess::RunAs(_) | DataAccess::ShellUser => {
            send_chunks(t, access, local, staged, fresh).await?
        }
    }
    // `push` and `exec-in` prove nothing: this is the only proof the bytes
    // arrived whole.
    match device_sha(t, access, staged).await {
        Ok(sha) if sha == want => Ok(()),
        Ok(_) => Err("The copy sent to the device didn't arrive whole.".to_owned()),
        Err(details) => Err(format!(
            "The copy sent to the device couldn't be checked: {details}"
        )),
    }
}

/// Sends `local` to `staged` through `exec-in` as `access`, in chunks of
/// at most [`EXEC_IN_CAP`] bytes: the first (also for an empty file) with
/// [`STAGE_SCRIPT`], the rest with [`APPEND_SCRIPT`] (which touches the
/// staging folder and the folders in `fresh`). One chunk is held at a time.
async fn send_chunks(
    t: &Target,
    access: &DataAccess,
    local: &Path,
    staged: &str,
    fresh: &[&str],
) -> Result<(), String> {
    let read_failed = |e: io::Error| format!("The file to send couldn't be read: {}", e.kind());
    let mut file = tokio::fs::File::open(local).await.map_err(read_failed)?;
    let mut chunk = vec![0u8; EXEC_IN_CAP];
    let mut first = true;
    loop {
        let mut filled = 0;
        while filled < chunk.len() {
            let room = chunk.get_mut(filled..).unwrap_or_default();
            match file.read(room).await {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(read_failed(e)),
            }
        }
        if filled == 0 && !first {
            return Ok(());
        }
        let mut words = vec!["sh", "-c", STAGE_SCRIPT, "sh", staged];
        if !first {
            words = vec!["sh", "-c", APPEND_SCRIPT, "sh", staged];
            words.extend_from_slice(fresh);
        }
        let argv = access.wrap(&words);
        let args: Vec<&str> = argv.iter().map(String::as_str).collect();
        let bytes = chunk.get(..filled).unwrap_or_default();
        t.adb
            .exec_in(&t.serial, &args, bytes, IO_TIMEOUT)
            .await
            .map_err(|e| format!("The copy couldn't be sent to the device: {e}"))?;
        first = false;
        if filled < chunk.len() {
            return Ok(());
        }
    }
}

/// Where a database's files are on the device, as the edit copy proved
/// them: the resolved path (its folder with every link resolved) and the
/// uid that must own each file. Every read checks both again in its own
/// run.
#[derive(Clone, Copy)]
pub(crate) struct DbSource<'a> {
    pub resolved: &'a str,
    pub uid: u64,
}

impl fmt::Debug for DbSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbSource")
            .field("resolved_len", &self.resolved.len())
            .field("uid", &self.uid)
            .finish()
    }
}

/// The edit copy's reader for a backup part.
fn fetch_part(part: DbPart) -> Part {
    match part {
        DbPart::Main => Part::Main,
        DbPart::Wal => Part::Wal,
        DbPart::Journal => Part::Journal,
    }
}

/// Backs up the device's current database (decision 12): each part in
/// `present` (the main file among them) is read from `source` as `access`
/// (folder, link and owner checked in the same run) into a draft of
/// `store`, at most the store's byte cap in all, each read given up after
/// [`DB_IDLE`] without data; then the draft is committed as one record of
/// `path` on `device`, pruning the oldest past the caps (never the newest of
/// each path in `pinned`). A part that is gone, no longer a regular file or
/// moved refuses the backup: the caller compared these files just before.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn backup_database(
    t: &Target,
    access: &DataAccess,
    store: &BackupStore,
    device: &str,
    path: &str,
    source: &DbSource<'_>,
    present: &[DbPart],
    pinned: &[String],
) -> Result<(BackupInfo, PruneNote), UserError> {
    let name = name_for_text(path);
    let title = || format!("Couldn't back up {name}");
    let kept_failed = |e: io::Error| {
        uerr(
            title(),
            "The backup couldn't be kept on this computer, so nothing was written. Check the free space.",
            e.kind().to_string(),
        )
    };
    let (dir, file) = match source.resolved.rsplit_once('/') {
        Some((dir, file)) if !dir.is_empty() && !file.is_empty() => (dir, file),
        _ => {
            return Err(uerr(
                title(),
                "Not a database path; nothing was written.",
                "",
            ));
        }
    };
    if !present.contains(&DbPart::Main) {
        return Err(uerr(
            title(),
            "Its main file is missing; nothing was written.",
            "",
        ));
    }
    let draft = store.begin_database(device, path).map_err(kept_failed)?;
    let uid = source.uid.to_string();
    let mut total: u64 = 0;
    for part in DbPart::ALL.into_iter().filter(|p| present.contains(p)) {
        let side = format!("{file}{}", part.suffix());
        let read = Read::Pinned {
            dir,
            file: &side,
            uid: &uid,
        };
        let room = store.max_bytes().saturating_sub(total);
        let dest = draft.part_file(part);
        match fetch(
            t,
            access,
            fetch_part(part),
            read,
            dest,
            room,
            DB_IDLE,
            &name,
        )
        .await
        {
            Ok(n) => total = total.saturating_add(n),
            Err(Fetch::TooBig) => return Err(uerr(title(), BACKUP_TOO_BIG, "")),
            Err(Fetch::Missing | Fetch::NotRegular | Fetch::Moved) => {
                return Err(uerr(
                    format!("{name} changed on the device"),
                    "Its files changed since they were checked, so no backup was taken and nothing was written. Try again.",
                    "",
                ));
            }
            Err(Fetch::Failed(e)) => {
                return Err(uerr(
                    title(),
                    "The database couldn't be read for its backup, so nothing was written. Try again.",
                    e.details,
                ));
            }
        }
    }
    let (present, pinned) = (present.to_vec(), pinned.to_vec());
    // The draft goes into the blocking task: an abort here can't remove its
    // files while the task still reads them (the task drops it).
    let committed = tokio::task::spawn_blocking(move || draft.commit(&present, &pinned))
        .await
        .map_err(|e| kept_failed(io::Error::other(e.to_string())))?;
    committed.map_err(|e| {
        if e.kind() == io::ErrorKind::FileTooLarge {
            uerr(title(), BACKUP_TOO_BIG, "")
        } else {
            kept_failed(e)
        }
    })
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::super::save::{SHA_SCRIPT, staging_dir};
    use super::*;
    use aemu_adb::{Adb, EXEC_IN_CAP};
    use aemu_avd::DeviceKind;
    use aemu_testkit::scripts::{AdbRule, scripted_adb};
    use std::path::{Path, PathBuf};

    const MIB: usize = 1024 * 1024;
    const LAST: &str = r#"eval "m=\${$#}""#;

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

    /// The fake device for staging: `mkdir` and `rm` answer their marker;
    /// `exec-in` writes (`cat >`) or appends (`cat >>`) its stdin to
    /// `device.bin` and logs its byte count to `counts`; `sha256sum` prints
    /// `sha` (empty: the SHA-256 of `device.bin`, computed by the test).
    fn stage_rules(dir: &Path, sha: &str) -> Vec<AdbRule> {
        let d = dir.display();
        let hash = if sha.is_empty() {
            format!("$(shasum -a 256 '{d}/device.bin' | cut -d' ' -f1)")
        } else {
            format!("'{sha}'")
        };
        vec![
            AdbRule::ok("*exec-in*\"cat >>\"*", "").then(&format!(
                "tee -a '{d}/device.bin' | wc -c | tr -d ' ' >> '{d}/counts'"
            )),
            AdbRule::ok("*exec-in*", "").then(&format!(
                "tee '{d}/device.bin' | wc -c | tr -d ' ' >> '{d}/counts'"
            )),
            AdbRule::ok("*sha256sum*", "").then(&format!(
                r#"{LAST}; eval "p=\${{$(($# - 1))}}"; printf '%s  %s\n%s' {hash} "$p" "$m""#
            )),
            AdbRule::ok("*\"rm -rf\"*", "").then(&format!(r#"{LAST}; printf %s "$m""#)),
            AdbRule::ok("*mkdir*", "").then(&format!(r#"{LAST}; printf %s "$m""#)),
        ]
    }

    fn write_local(dir: &Path, len: usize) -> PathBuf {
        let local = dir.join("local.db");
        let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        std::fs::write(&local, bytes).unwrap();
        local
    }

    /// The 16 hex digits after `aemu-edit-` in `call`.
    fn staging_hex(call: &str) -> String {
        let at = call.find("aemu-edit-").expect("a staging folder") + "aemu-edit-".len();
        call[at..at + 16].to_owned()
    }

    #[test]
    fn sha256_file_streams() {
        let dir = tempfile::tempdir().unwrap();
        let local = write_local(dir.path(), 3 * MIB + 7);
        let bytes = std::fs::read(&local).unwrap();
        assert_eq!(sha256_file(&local).unwrap(), crate::sha256_hex(&bytes));
        assert!(sha256_file(&dir.path().join("missing")).is_err());
    }

    #[tokio::test]
    async fn root_stages_by_push_and_checks_the_hash() {
        let dir = tempfile::tempdir().unwrap();
        let local = write_local(dir.path(), 1000);
        let want = sha256_file(&local).unwrap();
        let rules = stage_rules(dir.path(), &want);
        let (t, log) = target_with(dir.path(), &rules, DeviceKind::Research);
        let access = DataAccess::Root;
        let (staging, _) = staging_dir(&access);
        let staged = stage_file(&t, &access, &local, &staging, "f", &[])
            .await
            .unwrap();
        assert_eq!(staged.path(), format!("{staging}/f"));
        assert!(staged.path().starts_with("/data/local/tmp/aemu-edit-"));
        // The hash that was verified on the device, for the write's check.
        assert_eq!(staged.sha256(), want);
        let c = calls(&log);
        assert_eq!(c.len(), 3, "{c:?}");
        assert!(c[0].contains("mkdir"), "{c:?}");
        assert_eq!(
            c[1],
            format!("-s emulator-5554 push {} {staging}/f", local.display())
        );
        let hex = staging_hex(&c[1]);
        assert_eq!(hex.len(), 16);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{hex}");
        assert!(c[2].contains(SHA_SCRIPT) && c[2].contains(&format!("{staging}/f")));
        assert!(!c.iter().any(|x| x.contains("exec-in")), "{c:?}");
        // The caller removes the folder when it is done with it.
        staged.remove().await;
        let c = calls(&log);
        assert!(c[3].contains("rm -rf") && c[3].contains(&staging), "{c:?}");
    }

    #[tokio::test]
    async fn run_as_stages_in_4_mib_chunks_into_the_app_cache() {
        assert_eq!(EXEC_IN_CAP, 4 * MIB);
        let dir = tempfile::tempdir().unwrap();
        let local = write_local(dir.path(), 9 * MIB);
        let rules = stage_rules(dir.path(), "");
        let (t, log) = target_with(dir.path(), &rules, DeviceKind::PlayStore);
        let access = DataAccess::RunAs("com.x".to_owned());
        let (staging, _) = staging_dir(&access);
        assert!(staging.starts_with("/data/data/com.x/cache/aemu-edit-"));
        let staged = stage_file(&t, &access, &local, &staging, "f", &[])
            .await
            .unwrap();
        assert_eq!(staged.path(), format!("{staging}/f"));
        let c = calls(&log);
        let ins: Vec<&String> = c.iter().filter(|x| x.contains("exec-in")).collect();
        assert_eq!(ins.len(), 3, "{c:?}");
        assert!(ins[0].contains(STAGE_SCRIPT), "{}", ins[0]);
        for x in &ins[1..] {
            assert!(x.contains(APPEND_SCRIPT), "{x}");
        }
        for x in &c {
            assert!(x.contains("'run-as' 'com.x' 'sh'"), "{x}");
        }
        for x in &ins {
            assert!(x.contains(&format!("{staging}/f")), "{x}");
        }
        assert!(!c.iter().any(|x| x.contains(" push ")), "{c:?}");
        let counts = std::fs::read_to_string(dir.path().join("counts")).unwrap();
        let counts: Vec<usize> = counts.lines().map(|l| l.parse().unwrap()).collect();
        assert_eq!(counts, vec![4 * MIB, 4 * MIB, MIB]);
        assert_eq!(
            std::fs::read(dir.path().join("device.bin")).unwrap(),
            std::fs::read(&local).unwrap()
        );
        assert!(c.last().unwrap().contains("sha256sum"), "{c:?}");
        staged.remove().await;
    }

    /// Each appended chunk names the staging folders still in use (a
    /// restore's earlier parts) after its own file, so the device touches
    /// them all as their owner (`run-as`).
    #[tokio::test]
    async fn every_appended_chunk_keeps_the_live_staging_folders_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let local = write_local(dir.path(), 9 * MIB);
        let rules = stage_rules(dir.path(), "");
        let (t, log) = target_with(dir.path(), &rules, DeviceKind::PlayStore);
        let access = DataAccess::RunAs("com.x".to_owned());
        let (staging, _) = staging_dir(&access);
        let (earlier, _) = staging_dir(&access);
        let staged = stage_file(&t, &access, &local, &staging, "f", &[&earlier])
            .await
            .unwrap();
        let c = calls(&log);
        let appends: Vec<&String> = c
            .iter()
            .filter(|x| x.contains("exec-in") && x.contains(APPEND_SCRIPT))
            .collect();
        assert_eq!(appends.len(), 2, "{c:?}");
        for x in appends {
            assert!(
                x.ends_with(&format!("'{staging}/f' '{earlier}'")),
                "the own file, then the earlier folder: {x}"
            );
            assert!(x.contains("'run-as' 'com.x'"), "as the owner: {x}");
        }
        staged.remove().await;
    }

    /// Runs `script` locally under sh with `args` and `stdin`; its stdout.
    fn sh_in(script: &str, args: &[&str], stdin: &[u8]) -> String {
        use std::io::Write;
        let mut child = std::process::Command::new("sh")
            .args(["-c", script, "sh"])
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let out = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Ages `dir`: its modification time `minutes` ago.
    fn age(dir: &Path, minutes: u64) {
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(minutes * 60);
        std::fs::File::open(dir)
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    fn minutes_old(dir: &Path) -> u64 {
        let m = std::fs::metadata(dir).unwrap().modified().unwrap();
        m.elapsed().unwrap_or_default().as_secs() / 60
    }

    /// A staging that runs past an hour (final re-review (c)): appending a
    /// chunk changes only the file, so the folder's age once grew from its
    /// first chunk. Each append now touches its folder and the other live
    /// folders it names; the sweep leaves them alone and still removes a
    /// real leftover.
    #[test]
    fn a_long_chunked_staging_keeps_a_fresh_mtime_and_survives_the_sweep() {
        use super::super::save::CACHE_SWEEP_SCRIPT;
        let cache = tempfile::tempdir().unwrap();
        let mk = |name: &str| {
            let d = cache.path().join(name);
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join("f"), b"first chunk").unwrap();
            d
        };
        let live = mk("aemu-edit-00000000000000a1");
        let earlier = mk("aemu-edit-00000000000000b2");
        let leftover = mk("aemu-edit-00000000000000c3");
        // Two hours into a slow restore.
        for d in [&live, &earlier, &leftover] {
            age(d, 120);
        }
        let f = live.join("f");
        sh_in(
            APPEND_SCRIPT,
            &[f.to_str().unwrap(), earlier.to_str().unwrap()],
            b" and more",
        );
        assert_eq!(std::fs::read(&f).unwrap(), b"first chunk and more");
        assert_eq!(minutes_old(&live), 0, "the folder was touched");
        assert_eq!(minutes_old(&earlier), 0, "the earlier part's too");
        assert_eq!(
            sh_in(
                CACHE_SWEEP_SCRIPT,
                &[cache.path().to_str().unwrap(), "MK"],
                b""
            ),
            "MK"
        );
        assert!(live.join("f").exists() && earlier.join("f").exists());
        assert!(!leftover.exists(), "a real leftover still goes");
        // A touch never makes a folder that isn't there.
        let gone = cache.path().join("aemu-edit-00000000000000d4");
        sh_in(
            APPEND_SCRIPT,
            &[f.to_str().unwrap(), gone.to_str().unwrap()],
            b"!",
        );
        assert!(!gone.exists());
        // The touch between parts names every live folder.
        age(&live, 120);
        age(&earlier, 120);
        let out = sh_in(
            TOUCH_SCRIPT,
            &["MK", live.to_str().unwrap(), earlier.to_str().unwrap()],
            b"",
        );
        assert_eq!(out, "MK");
        assert_eq!(minutes_old(&live), 0);
        assert_eq!(minutes_old(&earlier), 0);
    }

    #[tokio::test]
    async fn an_empty_file_is_staged_by_one_exec_in() {
        let dir = tempfile::tempdir().unwrap();
        let local = write_local(dir.path(), 0);
        let rules = stage_rules(dir.path(), "");
        let (t, log) = target_with(dir.path(), &rules, DeviceKind::PlayStore);
        let access = DataAccess::RunAs("com.x".to_owned());
        let (staging, _) = staging_dir(&access);
        let staged = stage_file(&t, &access, &local, &staging, "f", &[])
            .await
            .unwrap();
        let c = calls(&log);
        let ins: Vec<&String> = c.iter().filter(|x| x.contains("exec-in")).collect();
        assert_eq!(ins.len(), 1, "{c:?}");
        assert!(ins[0].contains(STAGE_SCRIPT));
        staged.remove().await;
    }

    #[tokio::test]
    async fn a_staged_hash_mismatch_is_an_error_and_the_folder_goes() {
        for (kind, access) in [
            (DeviceKind::Research, DataAccess::Root),
            (DeviceKind::PlayStore, DataAccess::RunAs("com.x".to_owned())),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let local = write_local(dir.path(), 100);
            let rules = stage_rules(dir.path(), &"0".repeat(64));
            let (t, log) = target_with(dir.path(), &rules, kind);
            let (staging, _) = staging_dir(&access);
            let e = stage_file(&t, &access, &local, &staging, "f", &[])
                .await
                .map(|s| s.path().to_owned())
                .unwrap_err();
            assert!(e.contains("didn't arrive whole"), "{e}");
            let c = calls(&log);
            let last = c.last().unwrap();
            assert!(
                last.contains("rm -rf") && last.contains(&staging),
                "the folder is removed: {c:?}"
            );
        }
    }

    /// A staging that is cancelled (its task aborted while the file is on
    /// its way) still removes its folder: the guard armed before `mkdir`
    /// spawns the removal when it is dropped.
    #[tokio::test]
    async fn a_cancelled_staging_removes_its_folder() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let local = write_local(dir.path(), 100);
        let rules = vec![
            AdbRule::ok("*\" push \"*", "").then(&format!(": > '{d}/pushing'; sleep 5")),
            AdbRule::ok("*\"rm -rf\"*", "").then(&format!(r#"{LAST}; printf %s "$m""#)),
            AdbRule::ok("*mkdir*", "").then(&format!(r#"{LAST}; printf %s "$m""#)),
        ];
        let (t, log) = target_with(dir.path(), &rules, DeviceKind::Research);
        let access = DataAccess::Root;
        let (staging, _) = staging_dir(&access);
        let task = tokio::spawn({
            let (access, local, staging) = (access.clone(), local.clone(), staging.clone());
            async move {
                stage_file(&t, &access, &local, &staging, "f", &[])
                    .await
                    .map(|s| s.path().to_owned())
            }
        });
        let pushing = dir.path().join("pushing");
        let wait = std::time::Instant::now();
        while !pushing.exists() {
            assert!(
                wait.elapsed() < std::time::Duration::from_secs(10),
                "no push"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let wait = std::time::Instant::now();
        loop {
            let c = calls(&log);
            if c.iter()
                .any(|x| x.contains("rm -rf") && x.contains(&staging))
            {
                break;
            }
            assert!(
                wait.elapsed() < std::time::Duration::from_secs(10),
                "the folder wasn't removed: {c:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn a_bad_name_or_folder_is_refused_before_the_device() {
        let dir = tempfile::tempdir().unwrap();
        let local = write_local(dir.path(), 10);
        let (t, log) = target_with(
            dir.path(),
            &stage_rules(dir.path(), ""),
            DeviceKind::Research,
        );
        for (folder, name) in [
            ("/data/local/tmp/aemu-edit-0123456789abcdef", "a/b"),
            ("/data/local/tmp/aemu-edit-0123456789abcdef", ".."),
            ("/data/local/tmp/aemu-edit-0123456789abcdef", ""),
            ("/data/local/tmp/x\ny", "f"),
            ("relative", "f"),
        ] {
            assert!(
                stage_file(&t, &DataAccess::Root, &local, folder, name, &[])
                    .await
                    .is_err()
            );
        }
        assert!(calls(&log).is_empty());
    }

    #[tokio::test]
    async fn a_file_over_the_database_limit_is_refused_before_the_device() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("big.db");
        // Sparse: no real 256 MiB is written.
        std::fs::File::create(&local)
            .unwrap()
            .set_len(super::super::dbcopy::DB_COPY_CAP + 1)
            .unwrap();
        let (t, log) = target_with(
            dir.path(),
            &stage_rules(dir.path(), ""),
            DeviceKind::Research,
        );
        let access = DataAccess::Root;
        let (staging, _) = staging_dir(&access);
        let e = stage_file(&t, &access, &local, &staging, "f", &[])
            .await
            .map(|s| s.path().to_owned())
            .unwrap_err();
        assert!(e.contains("too big"), "{e}");
        assert!(calls(&log).is_empty());
    }

    /// The fake device for a backup read: the pinned read script answers
    /// with `main`, `wal` or the missing marker for each file name.
    fn backup_rules(main: &str, wal: Option<&str>) -> Vec<AdbRule> {
        let wal = match wal {
            Some(w) => format!("printf %s '{w}'; printf %s \"$ok\""),
            None => "printf %s \"$miss\"".to_owned(),
        };
        vec![AdbRule::ok("*exec-out*", "").then(&format!(
            r#"eval "f=\${{$(($# - 5))}}"; eval "ok=\${{$(($# - 3))}}"; eval "miss=\${{$(($# - 1))}}"
case "$f" in *-wal) {wal};; *-journal) printf %s "$miss";; *) printf %s '{main}'; printf %s "$ok";; esac"#
        ))]
    }

    const RESOLVED: &str = "/data/user/0/com.x/databases/a.db";
    const OPENED: &str = "/data/data/com.x/databases/a.db";

    #[tokio::test]
    async fn backup_reads_each_part_pinned_and_keeps_one_record() {
        let dir = tempfile::tempdir().unwrap();
        let rules = backup_rules("MAIN", Some("WAL"));
        let (t, log) = target_with(dir.path(), &rules, DeviceKind::Research);
        let store = BackupStore::new(dir.path().join("backups"));
        let source = DbSource {
            resolved: RESOLVED,
            uid: 10_123,
        };
        let (info, _) = backup_database(
            &t,
            &DataAccess::Root,
            &store,
            "Phone",
            OPENED,
            &source,
            &[DbPart::Main, DbPart::Wal],
            &[],
        )
        .await
        .unwrap();
        assert_eq!(info.path, OPENED);
        assert_eq!(info.parts.len(), 2);
        assert_eq!(info.size, 7);
        let read = store.read_database("Phone", &info.id).unwrap();
        assert_eq!(std::fs::read(&read[0].1).unwrap(), b"MAIN");
        assert_eq!(std::fs::read(&read[1].1).unwrap(), b"WAL");
        // The parts fetched from the device are owner-only from the start.
        for (_, file, _) in &read {
            let f = std::fs::File::open(file).unwrap();
            assert!(aemu_platform::is_owner_only(&f).unwrap());
        }
        // Each read names the resolved folder, the file and the app's uid,
        // checked in the run that reads it.
        let c = calls(&log);
        assert_eq!(c.len(), 2, "{c:?}");
        assert!(
            c[0].contains("pwd -P") && c[0].contains("stat -c %u"),
            "{c:?}"
        );
        assert!(
            c[0].contains("'/data/user/0/com.x/databases' 'a.db' '10123'"),
            "{}",
            c[0]
        );
        assert!(c[1].contains("'a.db-wal' '10123'"), "{}", c[1]);
        // Nothing temporary is left in the device folder.
        let names: Vec<String> = std::fs::read_dir(store.device_dir("Phone").unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
    }

    #[tokio::test]
    async fn a_part_gone_from_the_device_refuses_the_backup() {
        let dir = tempfile::tempdir().unwrap();
        let rules = backup_rules("MAIN", None);
        let (t, _log) = target_with(dir.path(), &rules, DeviceKind::Research);
        let store = BackupStore::new(dir.path().join("backups"));
        let source = DbSource {
            resolved: RESOLVED,
            uid: 10_123,
        };
        let e = backup_database(
            &t,
            &DataAccess::Root,
            &store,
            "Phone",
            OPENED,
            &source,
            &[DbPart::Main, DbPart::Wal],
            &[],
        )
        .await
        .unwrap_err();
        assert!(e.next_step.contains("nothing was written"), "{e:?}");
        assert!(store.list("Phone", OPENED).is_empty());
        let names: Vec<String> = std::fs::read_dir(store.device_dir("Phone").unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.is_empty(), "{names:?}");
    }

    #[tokio::test]
    async fn a_backup_over_the_cap_refuses_with_its_reason() {
        let dir = tempfile::tempdir().unwrap();
        let rules = backup_rules(&"m".repeat(60), Some(&"w".repeat(60)));
        let (t, _log) = target_with(dir.path(), &rules, DeviceKind::Research);
        let store = BackupStore::with_limits(dir.path().join("backups"), 200, 100);
        let source = DbSource {
            resolved: RESOLVED,
            uid: 10_123,
        };
        let e = backup_database(
            &t,
            &DataAccess::Root,
            &store,
            "Phone",
            OPENED,
            &source,
            &[DbPart::Main, DbPart::Wal],
            &[],
        )
        .await
        .unwrap_err();
        assert_eq!(e.next_step, crate::filebackup::BACKUP_TOO_BIG, "{e:?}");
        let names: Vec<String> = std::fs::read_dir(store.device_dir("Phone").unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.is_empty(), "{names:?}");
    }
}
