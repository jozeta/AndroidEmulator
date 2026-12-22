//! Wrapper around the downloaded `adb` binary, run against a private adb server
//! on its own loopback port (never the user's default server on 5037).
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod appinfo;
mod applinks;
mod execio;
mod netquic;
mod netredir;
mod nettable;
mod ops;
mod parse;
mod plain;
mod procdetail;
mod procprops;
mod pty;
mod stream;
mod uidump;
pub use appinfo::*;
pub use applinks::{
    AppLinkState, FIRST_VERIFIER_CODE, MAX_APP_LINK_DOMAINS, MAX_APP_LINK_LINE, MAX_APP_LINK_LINES,
    MAX_UNKNOWN_STATE, get_app_links_argv, has_app_links_header, parse_app_links, reverify_argv,
};
pub use execio::*;
pub use netquic::{
    EPHEMERAL_PORTS, host_isolation_args, host_isolation_ipv6_failure, host_isolation_off_args,
    host_isolation_owned_args, quic_block_args,
};
pub use netredir::{
    MAX_REDIR_LINES, REDIR_ALIVE_SH, REDIR_COUNT_SH, REDIR_OFF_SH, REDIR_ON_SH, REDIR_PROBE_SH,
    REDIR_SWEEP_SH, REDIR_UIDS, RedirError, RedirMissing, parse_alive, parse_other_ports,
    parse_probe, redirect_alive_args, redirect_count_args, redirect_off_args, redirect_on_args,
    redirect_probe_args, redirect_sweep_args,
};
pub use nettable::{
    GuestSocket, MAX_NET_ROWS, MAX_PACKAGE_NAME, NET_CAP, parse_guest_sockets,
    parse_guest_sockets_checked, parse_packages_with_uid, parse_proc_net_tcp,
};
pub use ops::*;
pub use parse::*;
pub use plain::{LINE_LIMIT, escape_invisible, is_invisible_format, sanitize_line, sanitize_text};
pub use procdetail::*;
pub use procprops::*;
pub use pty::{MAX_COLS, MAX_ROWS, MAX_WRITE, PtySession, WriteStatus, wait_for_reapers};
pub use stream::*;
pub use uidump::{
    DUMPSYS_WINDOWS_ARGV, MAX_APPOPS_BYTES, MAX_DUMPSYS_BYTES, MAX_OVERLAY_APPS, MAX_WINDOW_LINE,
    MAX_WINDOW_LINES, MAX_WINDOWS, OVERLAY_APPOPS_ARGV, UI_DUMP_SH, UI_FAIL_MARKER, WindowFacts,
    WindowList, dump_result, parse_overlay_apps, parse_windows, read_cut_window_list,
    read_window_list, ui_dump_argv,
};

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const START_SERVER_TIMEOUT: Duration = Duration::from_secs(20);
/// Captured stdout and stderr are each capped at this many bytes.
const OUTPUT_CAP: usize = 1024 * 1024;
const STDERR_IN_ERROR_CAP: usize = 2048;
/// How long to keep draining pipes after adb exited (a daemonised server may
/// keep them open).
const DRAIN_GRACE: Duration = Duration::from_secs(1);
const MAX_SERIAL_LEN: usize = 64;
/// Variables adb honours that override `-P`, pick a device or change what it
/// logs and which keys it uses.
const ROUTING_VARS: [&str; 6] = [
    "ADB_SERVER_SOCKET",
    "ANDROID_ADB_SERVER_PORT",
    "ANDROID_ADB_SERVER_ADDRESS",
    "ANDROID_SERIAL",
    // Not routing, but they write adb's log to a file or load other keys.
    "ADB_TRACE",
    "ADB_VENDOR_KEYS",
];

/// Errors from running adb.
#[derive(Debug, thiserror::Error)]
pub enum AdbError {
    /// The adb binary could not be started.
    #[error("could not start adb: {0}")]
    Spawn(#[source] std::io::Error),
    /// adb did not finish in time.
    #[error("adb timed out")]
    Timeout,
    /// adb exited with a non-zero status.
    #[error("adb failed (exit code {code:?}): {stderr}")]
    Failed {
        /// Exit code, if the process exited normally.
        code: Option<i32>,
        /// Trimmed stderr (at most 2 KiB).
        stderr: String,
    },
    /// The device serial has an unsafe or malformed form.
    #[error("invalid device serial")]
    InvalidSerial,
    /// The device (or `pm`/`monkey`/`install`) refused the request.
    #[error("the device refused: {reason}")]
    DeviceRefused {
        /// Short reason, from device output (untrusted, size-limited).
        reason: String,
    },
    /// A remote path is empty, relative, too long or has control characters.
    #[error("invalid device path")]
    InvalidPath,
    /// The path is one the file browser never deletes or renames.
    #[error("that path is protected")]
    ProtectedPath,
    /// A change as root would have reached shared storage (through a link,
    /// or `/data/media`): it is changed only as the shell user, so the
    /// device-side check refused it (exit 73) and nothing was changed.
    #[error("shared storage is changed only as the shell user, so nothing was changed")]
    SharedStorageAsRoot,
    /// A new file or folder name is not one plain name.
    #[error("invalid file name")]
    InvalidName,
    /// A log time is not `MM-DD HH:MM:SS.mmm`.
    #[error("invalid log time")]
    InvalidArgument,
    /// A package name does not look like an Android package name.
    #[error("invalid package name")]
    InvalidPackage,
    /// A permission name has characters Android permissions don't have.
    #[error("invalid permission name")]
    InvalidPermission,
    /// An app-op name is not like `COARSE_LOCATION`.
    #[error("invalid app-op name")]
    InvalidAppOp,
    /// A global setting's name or value has characters it may not have.
    #[error("invalid setting name or value")]
    InvalidSetting,
    /// More data than the allowed limit.
    #[error("the output is larger than the limit of {limit} bytes")]
    TooLarge {
        /// The limit in bytes.
        limit: u64,
    },
    /// The computer's free disk space fell below the minimum during a transfer.
    #[error("less than {min_free} bytes of disk space are free on this computer")]
    DiskLow {
        /// The minimum free space in bytes.
        min_free: u64,
    },
    /// The computer's free disk space could not be read, so a transfer can't
    /// be shown to be safe.
    #[error("the free disk space on this computer could not be read")]
    FreeSpaceUnknown,
    /// A transfer got no data for longer than its idle limit.
    #[error("the device stopped sending data")]
    Stalled,
    /// A local file operation failed.
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
}

/// A handle to the private adb server.
#[derive(Debug, Clone)]
pub struct Adb {
    bin: PathBuf,
    port: u16,
    env: Vec<(OsString, OsString)>,
    timeout: Duration,
    /// Serials whose `ls` has no `-Z` (shared by the clones of this handle).
    no_context: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

/// Serial of an emulator whose console port is `port`.
pub fn serial_for_console_port(port: u16) -> String {
    format!("emulator-{port}")
}

/// Environment line for the user's own tools to reach the private server.
pub fn tools_env_line(port: u16) -> String {
    format!("ADB_SERVER_SOCKET=tcp:127.0.0.1:{port}")
}

/// Quote one argument for the device's `sh`: `adb shell` joins its arguments
/// with spaces and the device shell re-parses them, so each one is wrapped in
/// single quotes (`'` becomes `'\''`).
fn device_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for c in arg.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// The host argv for running `args` on the device through `service`
/// (`shell` or `exec-out`): `-s <serial> <service> <line>`, where `line` is
/// every argument [`device_quote`]d and joined with spaces, as ONE argv
/// entry. adb versions differ in what they do to several arguments (adb 37
/// quotes every `exec-out` argument after the first again, so the device got
/// `'-c'`), but every version passes the first one as it is. No arguments:
/// no line.
fn device_argv(serial: &str, service: &str, args: &[&str]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec!["-s".into(), serial.into(), service.into()];
    if !args.is_empty() {
        argv.push(device_line(args).into());
    }
    argv
}

/// The one device command line [`device_argv`] sends for `args`: every
/// argument single-quoted for the device's `sh` (`'` becomes `'\''`) and
/// joined with spaces. For showing the exact line before it runs (the
/// component launcher's preview); it is not a check of the arguments.
pub fn device_line(args: &[&str]) -> String {
    let line: Vec<String> = args.iter().map(|a| device_quote(a)).collect();
    line.join(" ")
}

/// [`device_argv`] for `shell` with a pty forced on the device:
/// `-s <serial> shell -t -t <line>` (two `-t`, because adb's own stdin is
/// not a tty), the device command still ONE quoted line.
fn device_pty_argv(serial: &str, args: &[&str]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![
        "-s".into(),
        serial.into(),
        "shell".into(),
        "-t".into(),
        "-t".into(),
    ];
    argv.extend(device_argv(serial, "shell", args).into_iter().skip(3));
    argv
}

/// Serials go into argv after `-s`: reject anything that could be an option or
/// carry odd characters.
fn validate_serial(serial: &str) -> Result<(), AdbError> {
    let ok = !serial.is_empty()
        && serial.len() <= MAX_SERIAL_LEN
        && !serial.starts_with('-')
        && serial
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':'));
    if ok {
        Ok(())
    } else {
        Err(AdbError::InvalidSerial)
    }
}

fn parse_devices(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("* ") && !l.starts_with("List of devices"))
        .filter_map(|l| {
            // `adb devices` lines are `<serial>\t<state>`; anything else (e.g. a
            // server version mismatch message) is not a device.
            let (serial, rest) = l.split_once('\t')?;
            let serial = serial.trim();
            let rest = rest.trim();
            if serial.is_empty() || serial.contains(char::is_whitespace) {
                return None;
            }
            let state = KNOWN_STATES
                .iter()
                .find(|s| rest == **s || rest.starts_with(&format!("{s} ")))?;
            Some((serial.to_owned(), (*state).to_owned()))
        })
        .collect()
}

const KNOWN_STATES: [&str; 12] = [
    "device",
    "offline",
    "unauthorized",
    "bootloader",
    "recovery",
    "sideload",
    "rescue",
    "authorizing",
    "connecting",
    "host",
    "no permissions",
    "unknown",
];

/// Reads a pipe to the end, keeping at most `OUTPUT_CAP` bytes.
#[derive(Default)]
struct Capture {
    buf: Vec<u8>,
    truncated: bool,
}

impl Capture {
    async fn drain<R: AsyncRead + Unpin>(&mut self, mut reader: R) {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = OUTPUT_CAP - self.buf.len();
                    if n > room {
                        self.truncated = true;
                    }
                    self.buf.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
        }
    }

    /// Lossy text (device output is untrusted), with a note if it was cut.
    fn text(&self) -> String {
        let mut s = String::from_utf8_lossy(&self.buf).into_owned();
        if self.truncated {
            s.push_str("\n[output truncated]");
        }
        s
    }
}

struct Exec {
    code: Option<i32>,
    success: bool,
    stdout: String,
    stderr: String,
}

impl Exec {
    fn into_stdout(self) -> Result<String, AdbError> {
        if self.success {
            Ok(self.stdout)
        } else {
            Err(self.into_failed())
        }
    }

    fn into_failed(self) -> AdbError {
        AdbError::Failed {
            code: self.code,
            stderr: trim_to(self.stderr.trim(), STDERR_IN_ERROR_CAP),
        }
    }
}

fn trim_to(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

impl Adb {
    /// `bin` is the exact adb path (no PATH lookup); `env` is passed to every
    /// invocation (`ANDROID_USER_HOME` etc. come from the caller).
    pub fn new(bin: PathBuf, port: u16, env: Vec<(OsString, OsString)>) -> Self {
        Self {
            bin,
            port,
            env,
            timeout: DEFAULT_TIMEOUT,
            no_context: Default::default(),
        }
    }

    /// The port of the server this adb talks to.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Override the per-invocation timeout (default 30 s).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Build the adb command. Variables that would redirect adb to another
    /// server (or device) are removed from the inherited environment unless
    /// the caller's `env` sets them.
    fn command(&self, args: &[OsString]) -> Command {
        let mut cmd = Command::new(&self.bin);
        for var in ROUTING_VARS {
            cmd.env_remove(var);
        }
        cmd.arg("-P")
            .arg(self.port.to_string())
            .args(args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        aemu_platform::process::hide_console(&mut cmd);
        cmd
    }

    /// Run adb with `-P <port>` and `args`, bounded by `timeout`. Never passes
    /// `-a`, so the server stays on loopback.
    async fn exec(&self, args: &[OsString], timeout: Duration) -> Result<Exec, AdbError> {
        let mut cmd = self.command(args);
        let mut child = cmd.spawn().map_err(AdbError::Spawn)?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(AdbError::Spawn(std::io::Error::other("no pipes")));
        };
        let mut out = Capture::default();
        let mut err = Capture::default();
        let run = async {
            let readers = async {
                tokio::join!(out.drain(stdout), err.drain(stderr));
            };
            tokio::pin!(readers);
            let mut readers_done = false;
            let status = tokio::select! {
                s = child.wait() => s,
                () = &mut readers => {
                    readers_done = true;
                    child.wait().await
                }
            };
            if !readers_done {
                // adb forks a daemon that may hold the pipes open: don't wait for EOF forever.
                let _ = tokio::time::timeout(DRAIN_GRACE, &mut readers).await;
            }
            status
        };
        let status = match tokio::time::timeout(timeout, run).await {
            Ok(Ok(status)) => status,
            Ok(Err(e)) => return Err(AdbError::Spawn(e)),
            Err(_) => return Err(AdbError::Timeout),
        };
        Ok(Exec {
            code: status.code(),
            success: status.success(),
            stdout: out.text(),
            stderr: err.text(),
        })
    }

    async fn run(&self, args: &[&str], timeout: Duration) -> Result<String, AdbError> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        self.exec(&args, timeout).await?.into_stdout()
    }

    /// Start the private server.
    pub async fn start_server(&self) -> Result<(), AdbError> {
        self.run(&["start-server"], START_SERVER_TIMEOUT).await?;
        Ok(())
    }

    /// Stop the private server.
    pub async fn kill_server(&self) -> Result<(), AdbError> {
        self.run(&["kill-server"], self.timeout).await?;
        Ok(())
    }

    /// List `(serial, state)` pairs.
    pub async fn devices(&self) -> Result<Vec<(String, String)>, AdbError> {
        Ok(parse_devices(&self.run(&["devices"], self.timeout).await?))
    }

    /// Run a command on the device. Every argument is single-quoted for the
    /// device shell and the whole command line is one host argv entry (see
    /// [`device_argv`]).
    pub async fn shell(&self, serial: &str, args: &[&str]) -> Result<String, AdbError> {
        validate_serial(serial)?;
        let argv = device_argv(serial, "shell", args);
        self.exec(&argv, self.timeout).await?.into_stdout()
    }

    /// Wait until `sys.boot_completed` is `1` (polled every second).
    pub async fn wait_boot_completed(
        &self,
        serial: &str,
        timeout: Duration,
    ) -> Result<(), AdbError> {
        validate_serial(serial)?;
        let poll = async {
            loop {
                match self.shell(serial, &["getprop", "sys.boot_completed"]).await {
                    Ok(v) if v.trim() == "1" => return Ok(()),
                    // Device offline / not ready yet, or one slow call: keep polling.
                    Ok(_) | Err(AdbError::Failed { .. } | AdbError::Timeout) => {}
                    // Cannot succeed by waiting.
                    Err(e) => return Err(e),
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        tokio::time::timeout(timeout, poll)
            .await
            .map_err(|_| AdbError::Timeout)?
    }

    /// Whether the device's screen is on (`dumpsys power`, `mWakefulness=`).
    pub async fn screen_on(&self, serial: &str) -> Result<bool, AdbError> {
        let out = self.shell(serial, &["dumpsys", "power"]).await?;
        parse_wakefulness(&out).ok_or_else(|| AdbError::Failed {
            code: None,
            stderr: "no known mWakefulness value in the dumpsys power output".into(),
        })
    }

    /// Turns Android to landscape or portrait. Landscape pins it
    /// (`cmd window fixed-to-user-rotation enabled`, so even apps that ask
    /// for portrait, like the launcher, turn), turns auto-rotate off and sets
    /// `user_rotation` 1 (`ROTATION_90`). Portrait sets `user_rotation` 0 and
    /// gives Android back its defaults (not pinned, auto-rotate on), so apps
    /// can choose their orientation again. The commands are fixed: nothing
    /// variable reaches the device shell.
    pub async fn set_rotation(&self, serial: &str, landscape: bool) -> Result<(), AdbError> {
        let steps: [&[&str]; 3] = if landscape {
            [
                &["cmd", "window", "fixed-to-user-rotation", "enabled"],
                &["settings", "put", "system", "accelerometer_rotation", "0"],
                &["settings", "put", "system", "user_rotation", "1"],
            ]
        } else {
            [
                &["settings", "put", "system", "user_rotation", "0"],
                &["cmd", "window", "fixed-to-user-rotation", "default"],
                &["settings", "put", "system", "accelerometer_rotation", "1"],
            ]
        };
        for step in steps {
            self.shell(serial, step).await?;
        }
        Ok(())
    }

    /// Open the Android settings screen.
    pub async fn open_android_settings(&self, serial: &str) -> Result<(), AdbError> {
        self.shell(serial, &["am", "start", "-a", "android.settings.SETTINGS"])
            .await?;
        Ok(())
    }

    /// Power the device off.
    pub async fn reboot_poweroff(&self, serial: &str) -> Result<(), AdbError> {
        self.shell(serial, &["reboot", "-p"]).await?;
        Ok(())
    }

    /// Restart adbd as root. `Ok(false)` on production builds.
    pub async fn root(&self, serial: &str) -> Result<bool, AdbError> {
        validate_serial(serial)?;
        let argv: Vec<OsString> = vec!["-s".into(), serial.into(), "root".into()];
        let exec = self.exec(&argv, self.timeout).await?;
        let text = format!("{}\n{}", exec.stdout, exec.stderr);
        if text.contains("adbd cannot run as root in production builds") {
            Ok(false)
        } else if exec.success
            && (text.contains("restarting adbd as root")
                || text.contains("adbd is already running as root"))
        {
            Ok(true)
        } else if exec.success {
            Err(AdbError::Failed {
                code: exec.code,
                stderr: trim_to(text.trim(), STDERR_IN_ERROR_CAP),
            })
        } else {
            Err(exec.into_failed())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    mod fake {
        use super::*;
        use std::path::Path;

        pub use aemu_testkit::scripts::argv_words as argv;

        pub fn adb(dir: &Path, body: &str, port: u16) -> (Adb, PathBuf) {
            let (bin, log) = aemu_testkit::scripts::fake_adb(dir, body);
            (Adb::new(bin, port, vec![]), log)
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn screen_on_asks_dumpsys_power() {
        use aemu_testkit::scripts::{AdbRule, scripted_adb};
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, log) = scripted_adb(
            tmp.path(),
            &[AdbRule::ok(
                "*\"'dumpsys' 'power'\"*",
                "  mWakefulness=Asleep\n",
            )],
        );
        let adb = Adb::new(bin, 5137, vec![]);
        assert!(!adb.screen_on("emulator-5554").await.expect("answer"));
        let lines = fake::argv(&log);
        assert!(
            lines.ends_with(&["'dumpsys'".to_owned(), "'power'".to_owned()]),
            "{lines:?}"
        );
        let (bin, _) = scripted_adb(tmp.path(), &[]);
        let adb = Adb::new(bin, 5137, vec![]);
        assert!(adb.screen_on("emulator-5554").await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn landscape_pins_android_and_portrait_gives_it_back() {
        use aemu_testkit::scripts::scripted_adb;
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, log) = scripted_adb(tmp.path(), &[]);
        let adb = Adb::new(bin, 5137, vec![]);
        adb.set_rotation("emulator-5554", true)
            .await
            .expect("landscape");
        adb.set_rotation("emulator-5554", false)
            .await
            .expect("portrait");
        let lines: Vec<String> = fake::argv(&log)
            .join(" ")
            .split("-P ")
            .filter_map(|c| {
                c.split_once(" shell ")
                    .map(|(_, cmd)| cmd.trim().to_owned())
            })
            .collect();
        assert_eq!(
            lines,
            [
                // Landscape: pinned so even portrait-only apps (the
                // launcher) turn, auto-rotate off, ROTATION_90.
                "'cmd' 'window' 'fixed-to-user-rotation' 'enabled'",
                "'settings' 'put' 'system' 'accelerometer_rotation' '0'",
                "'settings' 'put' 'system' 'user_rotation' '1'",
                // Portrait: stock Android again, apps choose their orientation.
                "'settings' 'put' 'system' 'user_rotation' '0'",
                "'cmd' 'window' 'fixed-to-user-rotation' 'default'",
                "'settings' 'put' 'system' 'accelerometer_rotation' '1'",
            ]
        );
        assert!(adb.set_rotation("-bad", true).await.is_err());
    }

    #[test]
    fn parses_devices_output() {
        let out = "List of devices attached\nemulator-5554\tdevice\n\n";
        assert_eq!(
            parse_devices(out),
            vec![("emulator-5554".to_owned(), "device".to_owned())]
        );
    }

    #[test]
    fn parse_devices_skips_noise() {
        let out = "* daemon not running; starting now at tcp:127.0.0.1:5137\n* daemon started successfully\nList of devices attached\nemulator-5554\toffline\nbroken\n\nemulator-5556 unauthorized\nadb server version (41) doesn't match this client (40); killing...\nfoo\tbogus\nUSB1\tno permissions (user is not in the plugdev group)\n";
        assert_eq!(
            parse_devices(out),
            vec![
                ("emulator-5554".to_owned(), "offline".to_owned()),
                ("USB1".to_owned(), "no permissions".to_owned())
            ]
        );
    }

    #[test]
    fn routing_env_is_cleared_unless_supplied() {
        let env = vec![("ANDROID_SERIAL".into(), "emulator-5554".into())];
        let adb = Adb::new(PathBuf::from("adb"), 5137, env);
        let cmd = adb.command(&[]);
        let envs: std::collections::HashMap<_, _> = cmd.as_std().get_envs().collect();
        for var in [
            "ADB_SERVER_SOCKET",
            "ANDROID_ADB_SERVER_PORT",
            "ANDROID_ADB_SERVER_ADDRESS",
            "ADB_TRACE",
            "ADB_VENDOR_KEYS",
        ] {
            assert_eq!(envs.get(std::ffi::OsStr::new(var)), Some(&None), "{var}");
        }
        assert_eq!(
            envs.get(std::ffi::OsStr::new("ANDROID_SERIAL")),
            Some(&Some(std::ffi::OsStr::new("emulator-5554")))
        );
    }

    #[tokio::test]
    async fn missing_binary_is_spawn_error_quickly() {
        let adb = Adb::new(PathBuf::from("/nonexistent/adb"), 5137, vec![]);
        let started = std::time::Instant::now();
        let r = adb
            .wait_boot_completed("emulator-5554", Duration::from_secs(20))
            .await;
        assert!(matches!(r, Err(AdbError::Spawn(_))), "{r:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_holding_pipes_does_not_hang() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = fake::adb(dir.path(), "sleep 8 &\necho started", 5137);
        let started = std::time::Instant::now();
        adb.start_server().await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(4));
        let out = adb
            .run(&["start-server"], Duration::from_secs(20))
            .await
            .unwrap();
        assert_eq!(out.trim(), "started");
    }

    #[test]
    fn tools_env_line_format() {
        assert_eq!(tools_env_line(5137), "ADB_SERVER_SOCKET=tcp:127.0.0.1:5137");
        assert_eq!(serial_for_console_port(5554), "emulator-5554");
    }

    #[test]
    fn device_quote() {
        assert_eq!(super::device_quote("abc"), "'abc'");
        assert_eq!(super::device_quote(""), "''");
        assert_eq!(super::device_quote("it's"), "'it'\\''s'");
        assert_eq!(super::device_quote("; rm -rf /"), "'; rm -rf /'");
    }

    #[test]
    fn serial_validation() {
        for ok in ["emulator-5554", "192.168.0.1:5555", "AB12_x.y"] {
            assert!(validate_serial(ok).is_ok(), "{ok}");
        }
        let long = "a".repeat(65);
        for bad in ["", "-s", "a b", "a;b", "a\nb", "é", long.as_str()] {
            assert!(
                matches!(validate_serial(bad), Err(AdbError::InvalidSerial)),
                "{bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_serial_never_spawns() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = fake::adb(dir.path(), "", 5137);
        let err = adb.shell("-e", &["id"]).await.unwrap_err();
        assert!(matches!(err, AdbError::InvalidSerial));
        assert!(fake::argv(&log).is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_passes_args_without_host_shell() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = fake::adb(dir.path(), "echo ok", 5137);
        let out = adb
            .shell("emulator-5554", &["echo", "; rm -rf /"])
            .await
            .unwrap();
        assert_eq!(out.trim(), "ok");
        let argv = aemu_testkit::scripts::argv(&log);
        assert_eq!(
            argv,
            vec![
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "shell",
                "'echo' '; rm -rf /'"
            ]
        );
        assert_eq!(argv.iter().filter(|a| a.contains("rm -rf")).count(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn uses_private_port() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = fake::adb(dir.path(), "", 5137);
        adb.start_server().await.unwrap();
        adb.kill_server().await.unwrap();
        let argv = fake::argv(&log);
        assert_eq!(
            argv,
            vec!["-P", "5137", "start-server", "-P", "5137", "kill-server"]
        );
        assert!(!argv.iter().any(|a| a == "-a"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn devices_runs_and_parses() {
        let dir = tempfile::tempdir().unwrap();
        let body = "printf 'List of devices attached\\nemulator-5554\\tdevice\\n\\n'";
        let (adb, _) = fake::adb(dir.path(), body, 5137);
        assert_eq!(
            adb.devices().await.unwrap(),
            vec![("emulator-5554".to_owned(), "device".to_owned())]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failure_carries_code_and_trimmed_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let body = "head -c 5000 /dev/zero | tr '\\0' 'x' >&2; exit 3";
        let (adb, _) = fake::adb(dir.path(), body, 5137);
        match adb.shell("emulator-5554", &["id"]).await.unwrap_err() {
            AdbError::Failed { code, stderr } => {
                assert_eq!(code, Some(3));
                assert_eq!(stderr.len(), STDERR_IN_ERROR_CAP);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn times_out_and_kills() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = fake::adb(dir.path(), "exec sleep 10", 5137);
        let adb = adb.with_timeout(Duration::from_millis(200));
        let started = std::time::Instant::now();
        assert!(matches!(adb.devices().await, Err(AdbError::Timeout)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn output_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let body = "head -c 3000000 /dev/zero | tr '\\0' 'x'";
        let (adb, _) = fake::adb(dir.path(), body, 5137);
        let out = adb.shell("emulator-5554", &["cat"]).await.unwrap();
        assert!(out.len() < OUTPUT_CAP + 100);
        assert!(out.contains("truncated"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn root_outcomes() {
        for (body, expected) in [
            ("echo 'restarting adbd as root'", true),
            ("echo 'adbd is already running as root'", true),
            ("echo 'adbd cannot run as root in production builds'", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (adb, _) = fake::adb(dir.path(), body, 5137);
            assert_eq!(adb.root("emulator-5554").await.unwrap(), expected, "{body}");
        }
        // Some adb versions print the production-build message on stderr with exit 1.
        let dir = tempfile::tempdir().unwrap();
        let body = "echo 'adbd cannot run as root in production builds' >&2; exit 1";
        let (adb, _) = fake::adb(dir.path(), body, 5137);
        assert!(!adb.root("emulator-5554").await.unwrap());
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = fake::adb(dir.path(), "echo 'something else'", 5137);
        assert!(matches!(
            adb.root("emulator-5554").await,
            Err(AdbError::Failed { .. })
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wait_boot_completed_polls() {
        let dir = tempfile::tempdir().unwrap();
        let counter = dir.path().join("count");
        let body = format!(
            "echo x >> '{c}'; if [ \"$(wc -l < '{c}')\" -ge 2 ]; then echo 1; else echo 0; fi",
            c = counter.display()
        );
        let (adb, _) = fake::adb(dir.path(), &body, 5137);
        adb.wait_boot_completed("emulator-5554", Duration::from_secs(10))
            .await
            .unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let (adb, _) = fake::adb(dir2.path(), "echo 0", 5137);
        assert!(matches!(
            adb.wait_boot_completed("emulator-5554", Duration::from_millis(300))
                .await,
            Err(AdbError::Timeout)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn settings_and_poweroff_commands() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = fake::adb(dir.path(), "", 5137);
        adb.open_android_settings("emulator-5554").await.unwrap();
        adb.reboot_poweroff("emulator-5554").await.unwrap();
        let argv = fake::argv(&log).join(" ");
        assert!(argv.contains("'am' 'start' '-a' 'android.settings.SETTINGS'"));
        assert!(argv.contains("'reboot' '-p'"));
    }
}
