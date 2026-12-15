//! Device operations on top of [`Adb`]: install, apps, files, processes, root
//! and streaming `exec-out`. Device output is untrusted: lossy, capped, and
//! remote paths and package names are validated before anything is spawned.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    Adb, AdbError, Capture, DRAIN_GRACE, Exec, FileEntry, PackageInfo, ProcessInfo,
    STDERR_IN_ERROR_CAP, device_quote, install_failure_reason, parse_apk_paths, parse_ls_la,
    parse_package_list, parse_ps, trim_to, valid_package_name, validate_serial,
};

const INSTALL_TIMEOUT: Duration = Duration::from_secs(300);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(600);
const WAIT_FOR_DEVICE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest remote path accepted.
const MAX_REMOTE_PATH: usize = 4096;
/// Most packages, processes or directory entries returned.
pub const MAX_ITEMS: usize = 5000;
const MAX_REASON: usize = 200;

/// How much a transfer from the device may write on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferLimits {
    /// Most bytes written.
    pub max_bytes: u64,
    /// The transfer stops when less than this is free on the volume.
    pub min_free: u64,
}

impl TransferLimits {
    /// 2 GiB at most, and stop when less than 1 GiB is free.
    pub const DEFAULT: TransferLimits = TransferLimits {
        max_bytes: 2 * 1024 * 1024 * 1024,
        min_free: 1024 * 1024 * 1024,
    };
}

/// Bytes in the regular files at or under `path`; links are not followed.
pub fn tree_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    std::fs::read_dir(path).map_or(0, |entries| {
        entries
            .flatten()
            .map(|e| tree_size(&e.path()))
            .fold(0, u64::saturating_add)
    })
}

/// How often a running transfer's size and the free disk space are checked.
const WATCH_EVERY: Duration = Duration::from_millis(250);

/// Whether `written` bytes at `path` break `limits` (free space that can't be
/// read doesn't stop the transfer).
fn over_limits(path: &Path, written: u64, limits: TransferLimits) -> Result<(), AdbError> {
    if written > limits.max_bytes {
        return Err(AdbError::TooLarge {
            limit: limits.max_bytes,
        });
    }
    if aemu_platform::free_space(path).is_ok_and(|free| free < limits.min_free) {
        return Err(AdbError::DiskLow {
            min_free: limits.min_free,
        });
    }
    Ok(())
}

/// Checks the size of `watch` (everything under it) against `limits`.
async fn check_tree(watch: &Path, limits: TransferLimits) -> Result<(), AdbError> {
    let path = watch.to_path_buf();
    let size = tokio::task::spawn_blocking(move || tree_size(&path))
        .await
        .unwrap_or(0);
    over_limits(watch, size, limits)
}

/// A directory listing, capped at 5 000 entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirListing {
    /// The entries (directories first, then by name).
    pub entries: Vec<FileEntry>,
    /// More entries existed than were returned.
    pub truncated: bool,
}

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

fn first_nonempty_line(s: &str) -> String {
    let line = s.lines().map(str::trim).find(|l| !l.is_empty());
    trim_to(line.unwrap_or(""), MAX_REASON)
}

impl Adb {
    /// Like `shell` but returns the whole result (a non-zero exit is not an error here).
    async fn shell_exec(&self, serial: &str, args: &[&str]) -> Result<Exec, AdbError> {
        validate_serial(serial)?;
        let mut argv: Vec<OsString> = os(&["-s", serial, "shell"]);
        argv.extend(args.iter().map(|a| OsString::from(device_quote(a))));
        self.exec(&argv, self.timeout).await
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

    /// The APK paths of a package (`pm path`).
    pub async fn apk_paths(&self, serial: &str, pkg: &str) -> Result<Vec<String>, AdbError> {
        validate_serial(serial)?;
        validate_package(pkg)?;
        Ok(parse_apk_paths(
            &self.shell(serial, &["pm", "path", pkg]).await?,
        ))
    }

    /// `adb pull <remote> <local>`. `remote` is one raw argv entry (adb does
    /// not run pull through `sh`). While adb runs, everything under `watch`
    /// (which holds `local`) is measured every 250 ms, and adb is killed when
    /// it passes `limits.max_bytes` or the volume's free space drops below
    /// `limits.min_free`. The caller removes what was written.
    pub async fn pull(
        &self,
        serial: &str,
        remote: &str,
        local: &Path,
        watch: &Path,
        limits: TransferLimits,
    ) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_remote_path(remote)?;
        let mut argv = os(&["-s", serial, "pull", remote]);
        argv.push(local_arg(local));
        // Dropping the adb future kills adb (`kill_on_drop`).
        let run = self.exec(&argv, TRANSFER_TIMEOUT);
        tokio::pin!(run);
        let mut every = tokio::time::interval(WATCH_EVERY);
        let exec = loop {
            tokio::select! {
                exec = &mut run => break exec?,
                _ = every.tick() => check_tree(watch, limits).await?,
            }
        };
        // It may have finished between two looks.
        check_tree(watch, limits).await?;
        exec.into_stdout()?;
        Ok(())
    }

    /// `adb push <local> <remote_dir>`.
    pub async fn push(&self, serial: &str, local: &Path, remote_dir: &str) -> Result<(), AdbError> {
        validate_serial(serial)?;
        validate_remote_path(remote_dir)?;
        let mut argv = os(&["-s", serial, "push"]);
        argv.push(local_arg(local));
        argv.push(remote_dir.into());
        self.exec(&argv, TRANSFER_TIMEOUT).await?.into_stdout()?;
        Ok(())
    }

    /// List a directory (`ls -la`). A partly unreadable directory still
    /// returns what could be read.
    pub async fn list_dir(&self, serial: &str, path: &str) -> Result<DirListing, AdbError> {
        validate_serial(serial)?;
        validate_remote_path(path)?;
        let mut dir = path.to_owned();
        if !dir.ends_with('/') {
            dir.push('/');
        }
        let exec = self.shell_exec(serial, &["ls", "-lab", &dir]).await?;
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
        Ok(DirListing { entries, truncated })
    }

    /// Running processes (`ps -A`), at most 5 000.
    pub async fn processes(&self, serial: &str) -> Result<Vec<ProcessInfo>, AdbError> {
        let out = self
            .shell(serial, &["ps", "-A", "-o", "PID,PPID,USER,NAME"])
            .await?;
        let mut v = parse_ps(&out);
        v.truncate(MAX_ITEMS);
        Ok(v)
    }

    /// `kill <pid>`.
    pub async fn kill_process(&self, serial: &str, pid: u32) -> Result<(), AdbError> {
        self.shell(serial, &["kill", &pid.to_string()]).await?;
        Ok(())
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
        validate_serial(serial)?;
        let mut open = tokio::fs::OpenOptions::new();
        open.write(true).create_new(true);
        // The file holds data from the device: owner-only.
        #[cfg(unix)]
        open.mode(0o600);
        let file = open.open(dest).await?;
        let mut guard = RemoveOnDrop::new(dest);
        let mut argv = os(&["-s", serial, "exec-out"]);
        argv.extend(args.iter().map(|a| OsString::from(device_quote(a))));
        let run = self.stream_to(&argv, file, dest, limits);
        let result = match tokio::time::timeout(TRANSFER_TIMEOUT, run).await {
            Ok(r) => r,
            Err(_) => Err(AdbError::Timeout),
        };
        if result.is_ok() {
            guard.disarm();
        }
        result
    }

    async fn stream_to(
        &self,
        argv: &[OsString],
        mut file: tokio::fs::File,
        dest: &Path,
        limits: TransferLimits,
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
                loop {
                    let n = tokio::select! {
                        n = stdout.read(&mut chunk) => n?,
                        _ = every.tick() => {
                            if let Err(e) = over_limits(dest, total, limits) {
                                let _ = child.kill().await;
                                return Err(e);
                            }
                            continue;
                        }
                    };
                    if n == 0 {
                        break;
                    }
                    total += n as u64;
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
    use aemu_testkit::fixtures::{INSTALL_NO_ABIS, INSTALL_SUCCESS, LS_LA_SDCARD};
    use aemu_testkit::scripts::{AdbRule, argv, scripted_adb};

    const S: &str = "emulator-5554";

    fn adb_with(tmp: &Path, rules: &[AdbRule]) -> (Adb, std::path::PathBuf) {
        let (bin, log) = scripted_adb(tmp, rules);
        (Adb::new(bin, 5137, vec![]), log)
    }

    fn cap(max_bytes: u64) -> TransferLimits {
        TransferLimits {
            max_bytes,
            min_free: 0,
        }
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
    async fn pull_and_push_argv() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[]);
        let watch = tmp.path().join("w");
        adb.pull(
            S,
            "/sdcard/My Documents/a b.txt",
            Path::new("/tmp/out"),
            &watch,
            TransferLimits::DEFAULT,
        )
        .await
        .expect("pull");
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
                "pull",
                "/sdcard/My Documents/a b.txt",
                "/tmp/out",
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

    const PULL_GROWS: &str =
        r#"for last; do :; done; head -c 3000000 /dev/zero > "$last"; sleep 30"#;

    fn watched(tmp: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = tmp.join("watch");
        std::fs::create_dir(&dir).expect("dir");
        let local = dir.join("item");
        (dir, local)
    }

    #[tokio::test]
    async fn pull_is_stopped_past_the_size_limit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*pull*", "").then(PULL_GROWS)]);
        let (dir, local) = watched(tmp.path());
        let limits = TransferLimits {
            max_bytes: 1_000_000,
            min_free: 0,
        };
        let started = std::time::Instant::now();
        let err = adb
            .pull(S, "/sdcard/big", &local, &dir, limits)
            .await
            .expect_err("too large");
        assert!(
            matches!(err, AdbError::TooLarge { limit: 1_000_000 }),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));

        // A pull that ends before the first look is still checked.
        let tmp = tempfile::tempdir().expect("tempdir");
        let quick = r#"for last; do :; done; head -c 3000000 /dev/zero > "$last""#;
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*pull*", "").then(quick)]);
        let (dir, local) = watched(tmp.path());
        let err = adb.pull(S, "/sdcard/big", &local, &dir, limits).await;
        assert!(matches!(err, Err(AdbError::TooLarge { .. })), "{err:?}");
    }

    #[tokio::test]
    async fn pull_is_stopped_when_the_disk_runs_low() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*pull*", "").then("sleep 30")]);
        let (dir, local) = watched(tmp.path());
        let limits = TransferLimits {
            max_bytes: u64::MAX,
            min_free: u64::MAX,
        };
        let started = std::time::Instant::now();
        let err = adb
            .pull(S, "/sdcard/x", &local, &dir, limits)
            .await
            .expect_err("disk low");
        assert!(
            matches!(err, AdbError::DiskLow { min_free: u64::MAX }),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(10));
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
        };
        let started = std::time::Instant::now();
        let err = adb.exec_out_to_file(S, &["x"], &dest, limits).await;
        assert!(matches!(err, Err(AdbError::DiskLow { .. })), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(!dest.exists());
    }

    #[test]
    fn tree_size_counts_files_and_never_follows_links() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let d = tmp.path();
        std::fs::create_dir_all(d.join("a/b")).expect("dirs");
        std::fs::write(d.join("a/one"), [0u8; 10]).expect("write");
        std::fs::write(d.join("a/b/two"), [0u8; 5]).expect("write");
        let outside = tempfile::tempdir().expect("tempdir");
        std::fs::write(outside.path().join("big"), [0u8; 1000]).expect("write");
        std::os::unix::fs::symlink(outside.path(), d.join("a/link")).expect("link");
        assert_eq!(tree_size(d), 15);
        assert_eq!(tree_size(&d.join("a/one")), 10);
        assert_eq!(tree_size(&d.join("missing")), 0);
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
            adb.pull(S, "sdcard", p, p, TransferLimits::DEFAULT).await,
            Err(AdbError::InvalidPath)
        ));
        assert!(matches!(
            adb.push(S, p, "").await,
            Err(AdbError::InvalidPath)
        ));
        assert!(matches!(
            adb.list_dir(S, "/a\nb").await,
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
        let l = adb.list_dir(S, "/sdcard").await.expect("partial");
        assert_eq!(l.entries.len(), 6);
        assert!(!l.truncated);
        assert!(ends(&argv(&log), &["'ls'", "'-lab'", "'/sdcard/'"]));

        let tmp2 = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp2.path(),
            &[AdbRule::ok("*'ls'*", "")
                .exit(1)
                .then("echo 'ls: /data/: Permission denied' >&2")],
        );
        let err = adb.list_dir(S, "/data/").await.expect_err("refused");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("Permission denied")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn list_dir_caps_entries() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut out = String::new();
        for n in 0..6000 {
            out.push_str(&format!("-rw-r--r-- 1 root root 1 2026-12-15 10:00 f{n}\n"));
        }
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*'ls'*", &out)]);
        let l = adb.list_dir(S, "/sdcard/").await.expect("ok");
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
