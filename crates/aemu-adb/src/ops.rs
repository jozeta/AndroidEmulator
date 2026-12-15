//! Device operations on top of [`Adb`]: install, apps, files, processes, root
//! and streaming `exec-out`. Device output is untrusted: lossy, capped, and
//! remote paths and package names are validated before anything is spawned.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    Adb, AdbError, AppOpMode, Capture, DRAIN_GRACE, Exec, FileEntry, PackageInfo, ProcessInfo,
    STDERR_IN_ERROR_CAP, device_quote, dropped_ls_rows, install_failure_reason, parse_apk_paths,
    parse_ls_la, parse_package_list, parse_ps, trim_to, valid_app_op, valid_package_name,
    valid_permission, validate_serial,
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

/// Output of [`Adb::exec_out_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CappedOutput {
    /// At most `cap` bytes.
    pub bytes: Vec<u8>,
    /// More output was available than `cap`; the command was stopped.
    pub truncated: bool,
}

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

/// Unicode format characters (category Cf): bidi controls, zero-width and
/// joiner characters, the soft hyphen, the byte-order mark and tag characters.
/// They make a name look like another one.
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{8e2}'
        | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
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
/// invisible format character (bidi controls, zero-width characters).
pub fn valid_entry_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 255
        && n != "."
        && n != ".."
        && !n.contains('/')
        && !n.chars().any(|c| c.is_control() || is_format_char(c))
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

/// The folder and the last part of a plain path from [`checked_target`].
fn split_path(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some(("", name)) => ("/", name),
        Some((dir, name)) => (dir, name),
        None => ("/", path),
    }
}

/// The words to put before a device command: nothing, or `run-as <package>`
/// with a valid package name. Anything else is refused.
fn checked_prefix(prefix: &[String]) -> Result<Vec<&str>, AdbError> {
    match prefix {
        [] => Ok(Vec::new()),
        [run_as, package] if run_as == "run-as" && valid_package_name(package) => {
            Ok(vec!["run-as", package.as_str()])
        }
        _ => Err(AdbError::InvalidPackage),
    }
}

/// The path a device printed for `readlink -f` or `pwd`: one absolute line
/// without `.` or `..` parts, or `None`.
fn plain_answer(out: &str) -> Option<String> {
    let line = out.trim();
    if line.is_empty() || line.contains(['\n', '\r']) || validate_remote_path(line).is_err() {
        return None;
    }
    let parts = plain_components(line)?;
    Some(format!("/{}", parts.join("/")))
}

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

fn first_nonempty_line(s: &str) -> String {
    let line = s.lines().map(str::trim).find(|l| !l.is_empty());
    trim_to(line.unwrap_or(""), MAX_REASON)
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

    /// `dumpsys package <pkg>`, at most [`MAX_DUMP_BYTES`] of it (lossy text).
    pub async fn app_dump(&self, serial: &str, pkg: &str) -> Result<String, AdbError> {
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
        Ok(String::from_utf8_lossy(&out.bytes).into_owned())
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
    pub async fn app_ops(&self, serial: &str, pkg: &str) -> Result<String, AdbError> {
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
        Ok(String::from_utf8_lossy(&out.bytes).into_owned())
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

    /// Changes a device file or folder (see [`FsOp`]). Only items in the
    /// user areas of [`protected_path`] are changed, and the folder is
    /// resolved on the device first (`readlink -f`, else `cd -P`), so a link
    /// can't lead out of them: the commands get the resolved path. Every path
    /// and name is one argv entry after `--`, so no name is read as an option
    /// or by a shell. `prefix` is empty or `run-as <package>`.
    pub async fn fs_op(&self, serial: &str, prefix: &[String], op: FsOp) -> Result<(), AdbError> {
        validate_serial(serial)?;
        let prefix = checked_prefix(prefix)?;
        match op {
            FsOp::Delete(path) => {
                let path = checked_target(&path)?;
                let real = self.resolve_target(serial, &prefix, &path).await?;
                self.fs_run(serial, &prefix, &["rm", "-rf", "--", &real])
                    .await
            }
            FsOp::Mkdir(path) => {
                let path = checked_target(&path)?;
                if !valid_entry_name(split_path(&path).1) {
                    return Err(AdbError::InvalidName);
                }
                let real = self.resolve_target(serial, &prefix, &path).await?;
                self.fs_run(serial, &prefix, &["mkdir", "--", &real]).await
            }
            FsOp::Rename { from, to } => {
                let from = checked_target(&from)?;
                let to = checked_target(&to)?;
                let (from_dir, _) = split_path(&from);
                let (to_dir, to_name) = split_path(&to);
                if from_dir != to_dir || !valid_entry_name(to_name) {
                    return Err(AdbError::InvalidName);
                }
                let from = self.resolve_target(serial, &prefix, &from).await?;
                let to = self.resolve_target(serial, &prefix, &to).await?;
                // `mv -n` skips an existing target without saying so, so look
                // first (a dangling link counts as existing).
                for test in ["-e", "-L"] {
                    if self
                        .shell_with(serial, &prefix, &["test", test, &to])
                        .await?
                        .success
                    {
                        return Err(AdbError::DeviceRefused {
                            reason: "an item with that name already exists".to_owned(),
                        });
                    }
                }
                self.fs_run(serial, &prefix, &["mv", "-n", "--", &from, &to])
                    .await
            }
        }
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

    async fn fs_run(&self, serial: &str, prefix: &[&str], args: &[&str]) -> Result<(), AdbError> {
        let exec = self.shell_with(serial, prefix, args).await?;
        if exec.success {
            return Ok(());
        }
        let reason = match first_nonempty_line(&exec.stderr) {
            r if r.is_empty() => first_nonempty_line(&exec.stdout),
            r => r,
        };
        Err(AdbError::DeviceRefused {
            reason: if reason.is_empty() {
                "the device refused the change".to_owned()
            } else {
                reason
            },
        })
    }

    /// Running processes (`ps -A`), at most 5 000.
    pub async fn processes(&self, serial: &str) -> Result<Vec<ProcessInfo>, AdbError> {
        let out = self
            .shell(serial, &["ps", "-A", "-o", "PID,PPID,USER,S,NAME"])
            .await?;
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
        let run = self.stream_to(&argv, file, dest, limits, counter);
        let result = match tokio::time::timeout(TRANSFER_TIMEOUT, run).await {
            Ok(r) => r,
            Err(_) => Err(AdbError::Timeout),
        };
        if result.is_ok() {
            guard.disarm();
        }
        result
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
        let mut argv = os(&["-s", serial, "exec-out"]);
        argv.extend(args.iter().map(|a| OsString::from(device_quote(a))));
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
    use aemu_testkit::fixtures::{INSTALL_NO_ABIS, INSTALL_SUCCESS, LS_LA_SDCARD, LS_LABZ_APPDATA};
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
    async fn huge_dump_is_capped() {
        use crate::{MAX_DUMP_BYTES, parse_dumpsys_package};
        let tmp = tempfile::tempdir().expect("tempdir");
        let fixture = aemu_testkit::fixtures::DUMPSYS_PACKAGE_NOTES;
        let script = format!("cat <<'EOF'\n{fixture}EOF\nyes x | head -c 3145728");
        let (adb, _) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", "").then(&script)]);
        let text = adb.app_dump(S, "com.example.notes").await.expect("dump");
        assert_eq!(text.len(), MAX_DUMP_BYTES);
        let info = parse_dumpsys_package(&text, "com.example.notes").expect("still parses");
        assert_eq!(info.version_code, 42);
    }

    #[tokio::test]
    async fn app_dump_asks_dumpsys_package() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", "Packages:\n")]);
        assert_eq!(
            adb.app_dump(S, "com.example.notes").await.expect("dump"),
            "Packages:\n"
        );
        assert!(ends(
            &argv(&log),
            &["'dumpsys'", "'package'", "'com.example.notes'"]
        ));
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
        let text = adb.app_ops(S, "com.example.notes").await.expect("ops");
        assert!(text.contains("COARSE_LOCATION: ignore"));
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
    async fn hostile_names_stay_one_argument() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[resolves("/sdcard", "/sdcard")]);
        let path = "/sdcard/a b'; reboot ;'";
        adb.fs_op(S, &[], FsOp::Delete(path.into()))
            .await
            .expect("deleted");
        let a = argv(&log);
        assert!(
            ends(
                &a,
                &["'rm'", "'-rf'", "'--'", "'/sdcard/a b'\\''; reboot ;'\\'''"]
            ),
            "{a:?}"
        );
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                resolves("/sdcard", "/sdcard"),
                AdbRule::ok("*\"'test'\"*", "").exit(1),
            ],
        );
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
        let a = argv(&log);
        assert!(
            ends(
                &a,
                &[
                    "'mv'",
                    "'-n'",
                    "'--'",
                    "'/sdcard/-rf'",
                    "'/sdcard/$(reboot) `id`'"
                ]
            ),
            "{a:?}"
        );
        adb.fs_op(S, &[], FsOp::Mkdir("/sdcard/-p; x".into()))
            .await
            .expect("made");
        assert!(ends(&argv(&log), &["'mkdir'", "'--'", "'/sdcard/-p; x'"]));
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

    #[tokio::test]
    async fn rename_never_overwrites() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // `test -e <to>` succeeds: the target exists.
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                resolves("/sdcard", "/sdcard"),
                AdbRule::ok("*\"'test'\"*", ""),
            ],
        );
        let err = adb
            .fs_op(
                S,
                &[],
                FsOp::Rename {
                    from: "/sdcard/a".into(),
                    to: "/sdcard/b".into(),
                },
            )
            .await
            .expect_err("exists");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("already exists")),
            "{err:?}"
        );
        assert!(!argv(&log).iter().any(|x| x == "'mv'"));
        // Otherwise `mv -n` is what runs, and a refusal of the device shows.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                resolves("/sdcard", "/sdcard"),
                AdbRule::ok("*\"'test'\"*", "").exit(1),
                AdbRule::ok("*\"'mv'\"*", "")
                    .exit(1)
                    .then("echo 'mv: /sdcard/a: Permission denied' >&2"),
            ],
        );
        let err = adb
            .fs_op(
                S,
                &[],
                FsOp::Rename {
                    from: "/sdcard/a".into(),
                    to: "/sdcard/b".into(),
                },
            )
            .await
            .expect_err("refused");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("Permission denied")),
            "{err:?}"
        );
        assert!(argv(&log).iter().any(|x| x == "'-n'"));
    }

    #[tokio::test]
    async fn delete_goes_through_run_as_for_a_debuggable_app() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                resolves("/data/data/com.x/files", "/data/data/com.x/files"),
                resolves("/sdcard", "/sdcard"),
            ],
        );
        let prefix = vec!["run-as".to_owned(), "com.x".to_owned()];
        adb.fs_op(S, &prefix, FsOp::Delete("/data/data/com.x/files/a/".into()))
            .await
            .expect("ok");
        assert!(ends(
            &argv(&log),
            &[
                "'run-as'",
                "'com.x'",
                "'rm'",
                "'-rf'",
                "'--'",
                "'/data/data/com.x/files/a'"
            ]
        ));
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

    #[tokio::test]
    async fn a_failed_delete_is_the_devices_refusal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(
            tmp.path(),
            &[
                resolves("/sdcard", "/sdcard"),
                AdbRule::ok("*'rm'*", "")
                    .exit(1)
                    .then("echo 'rm: /sdcard/a: Read-only file system' >&2"),
            ],
        );
        let err = adb
            .fs_op(S, &[], FsOp::Delete("/sdcard/a".into()))
            .await
            .expect_err("refused");
        assert!(
            matches!(&err, AdbError::DeviceRefused { reason } if reason.contains("Read-only")),
            "{err:?}"
        );
    }

    fn resolves(parent: &str, to: &str) -> AdbRule {
        AdbRule::ok(
            &format!("*\"'readlink' '-f' '--' '{parent}'\"*"),
            &format!("{to}\n"),
        )
    }

    #[tokio::test]
    async fn a_link_into_a_system_area_is_refused() {
        for target in ["/data/data", "/", "/system/bin", "/data/system", "/data"] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (adb, log) = adb_with(tmp.path(), &[resolves("/sdcard/x", target)]);
            let err = adb
                .fs_op(S, &[], FsOp::Delete("/sdcard/x/y".into()))
                .await
                .expect_err(target);
            assert!(matches!(err, AdbError::ProtectedPath), "{target}: {err:?}");
            assert!(!argv(&log).iter().any(|x| x == "'rm'"), "{target}");
        }
        // Rename and new folder through the same link.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[resolves("/sdcard/x", "/data/misc")]);
        for op in [
            FsOp::Rename {
                from: "/sdcard/x/a".into(),
                to: "/sdcard/x/b".into(),
            },
            FsOp::Mkdir("/sdcard/x/new".into()),
        ] {
            let err = adb.fs_op(S, &[], op).await.expect_err("link");
            assert!(matches!(err, AdbError::ProtectedPath), "{err:?}");
        }
        assert!(!argv(&log).iter().any(|x| x == "'mv'" || x == "'mkdir'"));
    }

    #[tokio::test]
    async fn a_link_into_an_app_folder_is_allowed_through_run_as() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[resolves(
                "/data/data/com.x/files",
                "/data/user/0/com.x/files",
            )],
        );
        let prefix = vec!["run-as".to_owned(), "com.x".to_owned()];
        adb.fs_op(S, &prefix, FsOp::Delete("/data/data/com.x/files/a".into()))
            .await
            .expect("ok");
        assert!(argv(&log).iter().any(|x| x == "'rm'"));
        // The shared storage's own aliases resolve to allowed places.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _) = adb_with(tmp.path(), &[resolves("/sdcard", "/storage/emulated/0")]);
        adb.fs_op(S, &[], FsOp::Delete("/sdcard/a".into()))
            .await
            .expect("sdcard alias");
    }

    #[tokio::test]
    async fn the_folder_is_resolved_with_cd_when_readlink_is_missing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(
            tmp.path(),
            &[
                AdbRule::ok("*\"'readlink'\"*", "")
                    .exit(1)
                    .then("echo 'readlink: not found' >&2"),
                AdbRule::ok("*\"'sh' '-c'\"*", "/storage/emulated/0\n"),
            ],
        );
        adb.fs_op(S, &[], FsOp::Delete("/sdcard/a".into()))
            .await
            .expect("ok");
        let a = argv(&log);
        let at = a.iter().position(|x| x == "'sh'").expect("sh");
        assert_eq!(a[at + 1], "'-c'");
        assert!(a[at + 2].contains("cd -P -- "));
        assert_eq!(a[at + 3], "'sh'");
        assert_eq!(a[at + 4], "'/sdcard'");
        assert!(a.iter().any(|x| x == "'rm'"));
    }

    #[tokio::test]
    async fn an_unresolvable_or_hostile_answer_is_refused() {
        for (out, code) in [
            ("", 1),
            ("relative/path\n", 0),
            ("/sdcard/../data\n", 0),
            ("\n", 0),
            ("/sdcard\n/data\n", 0),
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let (adb, log) = adb_with(
                tmp.path(),
                &[
                    AdbRule::ok("*\"'readlink'\"*", out).exit(code),
                    AdbRule::ok("*\"'sh'\"*", "").exit(1),
                ],
            );
            let err = adb
                .fs_op(S, &[], FsOp::Delete("/sdcard/a".into()))
                .await
                .expect_err(out);
            assert!(
                matches!(
                    err,
                    AdbError::DeviceRefused { .. } | AdbError::ProtectedPath
                ),
                "{out:?}: {err:?}"
            );
            assert!(!argv(&log).iter().any(|x| x == "'rm'"), "{out:?}");
        }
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
        ] {
            assert!(!valid_entry_name(bad), "{bad:?}");
        }
        assert!(valid_entry_name("n\u{e5}me \u{1f600}"));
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
    async fn exec_out_bytes_returns_output() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = adb_with(tmp.path(), &[AdbRule::ok("*exec-out*", "hello")]);
        let out = adb
            .exec_out_bytes(S, &["cat", "/x"], 1000, Duration::from_secs(10))
            .await
            .expect("output");
        assert_eq!(out.bytes, b"hello");
        assert!(!out.truncated);
        assert_eq!(
            argv(&log),
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "exec-out",
                "'cat'",
                "'/x'"
            ]
        );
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
