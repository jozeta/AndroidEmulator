//! Long-running adb output (logcat, an interactive shell) read line by line.
//! Device output is untrusted: lossy UTF-8, every line capped, bounded memory.

use std::ffi::OsString;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::ChildStdin;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::{
    Adb, AdbError, DRAIN_GRACE, MAX_LINE_BYTES, device_argv, device_pty_argv, validate_serial,
};

const CHANNEL_CAPACITY: usize = 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Reads one line (without `\n` or a trailing `\r`), keeping at most `max`
/// bytes in `buf`: the rest of a longer line is read and thrown away, and `…`
/// is appended. `None` at end of stream with nothing pending.
async fn read_capped_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Option<String>> {
    buf.clear();
    let mut cut = false;
    let mut any = false;
    loop {
        let (used, done) = {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                break;
            }
            any = true;
            let (line, done) = match chunk.iter().position(|&b| b == b'\n') {
                Some(i) => (&chunk[..i], true),
                None => (chunk, false),
            };
            let room = max.saturating_sub(buf.len());
            if line.len() > room {
                cut = true;
            }
            buf.extend_from_slice(&line[..line.len().min(room)]);
            (line.len() + usize::from(done), done)
        };
        reader.consume(used);
        if done {
            break;
        }
    }
    if !any {
        return Ok(None);
    }
    if !cut && buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let mut s = String::from_utf8_lossy(buf).into_owned();
    if cut {
        s.push('…');
    }
    Ok(Some(s))
}

async fn pump<R: AsyncRead + Unpin>(reader: R, tx: mpsc::Sender<String>) {
    let mut reader = BufReader::with_capacity(8192, reader);
    let mut buf = Vec::new();
    loop {
        match read_capped_line(&mut reader, &mut buf, MAX_LINE_BYTES).await {
            Ok(Some(line)) => {
                if tx.send(line).await.is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                tracing::debug!("adb output reader stopped: {e}");
                break;
            }
        }
    }
}

/// Merged stdout and stderr lines of an adb child process.
#[derive(Debug)]
pub struct LineStream {
    rx: mpsc::Receiver<String>,
    stdin: Option<ChildStdin>,
    pid: Option<u32>,
    write_timeout: Duration,
    /// Dropping this (or sending on it) makes the supervisor kill the child.
    kill_tx: Option<oneshot::Sender<()>>,
    /// The exit code, sent once the child has exited (`None`: killed, or
    /// ended by a signal).
    exit_rx: Option<oneshot::Receiver<Option<i32>>>,
    supervisor: Option<JoinHandle<()>>,
}

impl LineStream {
    /// The next line, or `None` once both pipes are closed.
    pub async fn next_line(&mut self) -> Option<String> {
        self.rx.recv().await
    }

    /// Write `line` and a newline to the child's stdin (streams opened with
    /// stdin only). The write is bounded by the write timeout (a child that
    /// stops reading, for example because nobody drains the output, would
    /// otherwise block it forever). On timeout the session is killed, so no
    /// half-written line is left behind, and `AdbError::Timeout` is returned.
    pub async fn send_line(&mut self, line: &str) -> Result<(), AdbError> {
        let timeout = self.write_timeout;
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(AdbError::Io(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "the stream has no stdin",
            )));
        };
        let mut data = Vec::with_capacity(line.len() + 1);
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
        let write = async {
            stdin.write_all(&data).await?;
            stdin.flush().await
        };
        match tokio::time::timeout(timeout, write).await {
            Ok(r) => Ok(r?),
            Err(_) => {
                self.kill().await;
                Err(AdbError::Timeout)
            }
        }
    }

    /// Kill the adb child (not anything it started) and wait until it is gone
    /// and the readers have stopped. Never waits for a grandchild that kept a pipe open.
    pub async fn kill(&mut self) {
        self.stdin = None;
        if let Some(tx) = self.kill_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.supervisor.take() {
            let _ = h.await;
        }
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
    }

    /// The child's exit code once it has exited: `None` if it was killed or
    /// ended by a signal. Call it after the output has ended.
    pub async fn exit_code(&mut self) -> Option<i32> {
        self.exit_rx.take()?.await.ok().flatten()
    }

    /// How long [`send_line`](Self::send_line) may take (default 5 s).
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write_timeout = timeout;
    }

    /// Process id of the child, if it was known at spawn.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }
}

impl Adb {
    /// Start adb with `args` (same setup as every other call) and read its
    /// output line by line. With `with_stdin` the child's stdin is piped for
    /// [`LineStream::send_line`].
    pub async fn spawn_lines(
        &self,
        args: Vec<OsString>,
        with_stdin: bool,
    ) -> Result<LineStream, AdbError> {
        let mut cmd = self.command(&args);
        if with_stdin {
            cmd.stdin(Stdio::piped());
        }
        let mut child = cmd.spawn().map_err(AdbError::Spawn)?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            let _ = child.kill().await;
            return Err(AdbError::Spawn(std::io::Error::other("no pipes")));
        };
        let stdin = child.stdin.take();
        let pid = child.id();
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let readers = [
            tokio::spawn(pump(stdout, tx.clone())),
            tokio::spawn(pump(stderr, tx)),
        ];
        let (kill_tx, kill_rx) = oneshot::channel::<()>();
        let (exit_tx, exit_rx) = oneshot::channel::<Option<i32>>();
        let supervisor = tokio::spawn(async move {
            tokio::select! {
                status = child.wait() => {
                    let _ = exit_tx.send(status.ok().and_then(|s| s.code()));
                    // A daemon may hold the pipes open after adb exited:
                    // give the readers a moment, then stop them.
                    tokio::time::sleep(DRAIN_GRACE).await;
                }
                // A message or a dropped handle both mean: stop now.
                _ = kill_rx => {
                    let _ = child.kill().await;
                }
            }
            for r in &readers {
                r.abort();
            }
        });
        Ok(LineStream {
            rx,
            stdin,
            pid,
            write_timeout: WRITE_TIMEOUT,
            kill_tx: Some(kill_tx),
            exit_rx: Some(exit_rx),
            supervisor: Some(supervisor),
        })
    }

    /// `adb -s <serial> shell <args>` (one quoted line, as [`Adb::shell`]
    /// sends it), line by line; with `with_stdin` its stdin is piped for
    /// [`LineStream::send_line`], so a secret can reach the device command
    /// without being in the host's adb command line.
    pub async fn shell_lines(
        &self,
        serial: &str,
        args: &[&str],
        with_stdin: bool,
    ) -> Result<LineStream, AdbError> {
        validate_serial(serial)?;
        self.spawn_lines(device_argv(serial, "shell", args), with_stdin)
            .await
    }

    /// [`shell_lines`](Self::shell_lines) with a pty on the device
    /// (`shell -t -t <line>`, the same one quoted line), stdin closed. A
    /// program that block-buffers its output on a pipe (`frida-inject`)
    /// writes each line at once to a tty. What a pty changes: lines end in
    /// `\r\n` (the `\r` is stripped here, as on every stream), stderr comes
    /// merged into the same lines, the pty may add control bytes (callers
    /// make the text plain), and killing the stream hangs the pty up, so
    /// the device process gets SIGHUP.
    pub async fn shell_lines_pty(
        &self,
        serial: &str,
        args: &[&str],
    ) -> Result<LineStream, AdbError> {
        validate_serial(serial)?;
        self.spawn_lines(device_pty_argv(serial, args), false).await
    }

    /// `adb -s <serial> <args>`, line by line: a command the user typed, run
    /// as argv (never through a host shell). The caller has checked `args`.
    pub async fn run_user(
        &self,
        serial: &str,
        args: Vec<OsString>,
    ) -> Result<LineStream, AdbError> {
        validate_serial(serial)?;
        let mut argv: Vec<OsString> = vec!["-s".into(), serial.into()];
        argv.extend(args);
        self.spawn_lines(argv, false).await
    }

    /// `adb -s <serial> shell logcat -b <buffers> -v threadtime -T 2000`, line
    /// by line. No buffers means the default three (main, system, crash).
    pub async fn logcat(
        &self,
        serial: &str,
        buffers: &[LogBufferKind],
    ) -> Result<LineStream, AdbError> {
        self.logcat_since(serial, None, buffers).await
    }

    /// [`logcat`](Self::logcat), but starting at the log time `since`
    /// (`MM-DD HH:MM:SS.mmm`, as in a log line) instead of the last 2000 lines.
    /// It runs through `adb shell` with one quoted command line for the
    /// device's shell (see `device_argv`): the time holds a space, so it is
    /// quoted like every other device argument (`adb logcat` would split it
    /// in two).
    /// The buffer names come from [`LogBufferKind`], never from text.
    pub async fn logcat_since(
        &self,
        serial: &str,
        since: Option<&str>,
        buffers: &[LogBufferKind],
    ) -> Result<LineStream, AdbError> {
        validate_serial(serial)?;
        let from = match since {
            Some(t) if valid_log_time(t) => t,
            Some(_) => return Err(AdbError::InvalidArgument),
            None => "2000",
        };
        let list = buffer_list(buffers);
        let device = ["logcat", "-b", &list, "-v", "threadtime", "-T", from];
        self.spawn_lines(device_argv(serial, "shell", &device), false)
            .await
    }
}

/// A log buffer `logcat -b` can read. A closed list: nothing else reaches the
/// command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogBufferKind {
    Main,
    System,
    Crash,
    Events,
    Radio,
    Kernel,
    All,
}

impl LogBufferKind {
    /// The buffers read when none are chosen.
    pub const DEFAULT: [LogBufferKind; 3] = [
        LogBufferKind::Main,
        LogBufferKind::System,
        LogBufferKind::Crash,
    ];

    /// The name `logcat -b` takes.
    pub fn as_arg(self) -> &'static str {
        match self {
            LogBufferKind::Main => "main",
            LogBufferKind::System => "system",
            LogBufferKind::Crash => "crash",
            LogBufferKind::Events => "events",
            LogBufferKind::Radio => "radio",
            LogBufferKind::Kernel => "kernel",
            LogBufferKind::All => "all",
        }
    }

    /// The buffer called `name` (exactly as `logcat -b` spells it), if it is
    /// one of the allowed.
    pub fn from_arg(name: &str) -> Option<LogBufferKind> {
        [
            LogBufferKind::Main,
            LogBufferKind::System,
            LogBufferKind::Crash,
            LogBufferKind::Events,
            LogBufferKind::Radio,
            LogBufferKind::Kernel,
            LogBufferKind::All,
        ]
        .into_iter()
        .find(|k| k.as_arg() == name)
    }
}

/// The `-b` value for `buffers`: each once, in the order given; the default
/// three when empty.
fn buffer_list(buffers: &[LogBufferKind]) -> String {
    let mut seen: Vec<LogBufferKind> = Vec::new();
    for b in if buffers.is_empty() {
        &LogBufferKind::DEFAULT[..]
    } else {
        buffers
    } {
        if !seen.contains(b) {
            seen.push(*b);
        }
    }
    seen.iter()
        .map(|b| b.as_arg())
        .collect::<Vec<_>>()
        .join(",")
}

/// Whether `t` looks like a logcat time, `MM-DD HH:MM:SS.mmm`: only digits
/// and the separators, so it can't be taken for an option.
pub fn valid_log_time(t: &str) -> bool {
    t.len() == 18
        && t.bytes().enumerate().all(|(i, b)| match i {
            2 => b == b'-',
            5 => b == b' ',
            8 | 11 => b == b':',
            14 => b == b'.',
            _ => b.is_ascii_digit(),
        })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::{Duration, Instant};

    fn adb(dir: &Path, body: &str) -> (Adb, std::path::PathBuf) {
        let (bin, log) = aemu_testkit::scripts::fake_adb(dir, body);
        (Adb::new(bin, 5137, vec![]), log)
    }

    async fn all(s: &mut LineStream) -> Vec<String> {
        let mut v = Vec::new();
        while let Some(l) = tokio::time::timeout(Duration::from_secs(5), s.next_line())
            .await
            .expect("stream hung")
        {
            v.push(l);
        }
        v
    }

    #[tokio::test]
    async fn spawn_lines_yields_stdout_and_stderr_lines() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "echo a\necho b >&2");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        let mut lines = all(&mut s).await;
        lines.sort();
        assert_eq!(lines, ["a", "b"]);
        assert!(s.pid().is_some());
    }

    #[tokio::test]
    async fn long_lines_are_capped() {
        let dir = tempfile::tempdir().unwrap();
        let body = "head -c 100000 /dev/zero | tr '\\0' 'x'; echo; echo next";
        let (adb, _) = adb(dir.path(), body);
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        let first = s.next_line().await.unwrap();
        assert!(first.len() <= MAX_LINE_BYTES + 3, "{}", first.len());
        assert!(first.ends_with('…'));
        assert_eq!(s.next_line().await.unwrap(), "next");
    }

    #[tokio::test]
    async fn invalid_utf8_is_replaced_and_cr_stripped() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "printf '\\377ok\\r\\n'");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        let l = s.next_line().await.unwrap();
        assert!(l.contains("ok") && l.contains('\u{FFFD}'));
        assert!(!l.contains('\r'));
        assert_eq!(s.next_line().await, None);
    }

    #[tokio::test]
    async fn final_line_without_newline_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "printf 'tail'");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        assert_eq!(all(&mut s).await, ["tail"]);
    }

    #[test]
    fn only_log_times_are_accepted() {
        assert!(valid_log_time("12-15 10:00:01.123"));
        for bad in [
            "",
            "-x",
            "12-15 10:00:01",
            "12-15 10:00:01.12x",
            "12-15 10:00:01.1234",
        ] {
            assert!(!valid_log_time(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn logcat_since_starts_at_that_time() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = adb(dir.path(), "");
        let mut s = adb
            .logcat_since("emulator-5554", Some("12-15 10:00:01.123"), &[])
            .await
            .unwrap();
        assert_eq!(all(&mut s).await, Vec::<String>::new());
        assert_eq!(
            aemu_testkit::scripts::argv(&log),
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "shell",
                "'logcat' '-b' 'main,system,crash' '-v' 'threadtime' '-T' '12-15 10:00:01.123'"
            ]
        );
        assert!(matches!(
            adb.logcat_since("emulator-5554", Some("--help"), &[]).await,
            Err(AdbError::InvalidArgument)
        ));
    }

    #[tokio::test]
    async fn shell_lines_pty_forces_a_pty_and_keeps_one_line() {
        let dir = tempfile::tempdir().unwrap();
        // A pty ends lines in `\r\n`; stderr is merged (here: printed).
        let (adb, log) = adb(dir.path(), "printf 'a\\r\\nb c\\r\\n'");
        let mut s = adb
            .shell_lines_pty("emulator-5554", &["sh", "-c", "echo 'x'; exit", "sh", "1"])
            .await
            .unwrap();
        assert_eq!(all(&mut s).await, ["a", "b c"]);
        assert_eq!(
            aemu_testkit::scripts::argv(&log),
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "shell",
                "-t",
                "-t",
                r#"'sh' '-c' 'echo '\''x'\''; exit' 'sh' '1'"#
            ]
        );
        assert!(matches!(
            adb.shell_lines_pty("-x", &["id"]).await,
            Err(AdbError::InvalidSerial)
        ));
    }

    #[tokio::test]
    async fn logcat_argv() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = adb(dir.path(), "");
        let mut s = adb.logcat("emulator-5554", &[]).await.unwrap();
        assert_eq!(all(&mut s).await, Vec::<String>::new());
        assert_eq!(
            aemu_testkit::scripts::argv(&log),
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "shell",
                "'logcat' '-b' 'main,system,crash' '-v' 'threadtime' '-T' '2000'"
            ]
        );
        assert!(matches!(
            adb.logcat("-x", &[]).await,
            Err(AdbError::InvalidSerial)
        ));
    }

    #[tokio::test]
    async fn logcat_argv_has_buffers() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = adb(dir.path(), "");
        let mut s = adb
            .logcat(
                "emulator-5554",
                &[
                    LogBufferKind::Events,
                    LogBufferKind::Crash,
                    LogBufferKind::Events,
                ],
            )
            .await
            .unwrap();
        assert_eq!(all(&mut s).await, Vec::<String>::new());
        assert_eq!(
            aemu_testkit::scripts::argv(&log),
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "shell",
                "'logcat' '-b' 'events,crash' '-v' 'threadtime' '-T' '2000'"
            ],
            "in the order given, once each"
        );
    }

    #[test]
    fn buffer_names_come_from_a_fixed_list() {
        for name in [
            "main", "system", "crash", "events", "radio", "kernel", "all",
        ] {
            assert_eq!(
                LogBufferKind::from_arg(name).map(|k| k.as_arg()),
                Some(name)
            );
        }
        for bad in [
            "",
            "Main",
            "main,system",
            "-c",
            "main;id",
            "default",
            "all ",
        ] {
            assert_eq!(LogBufferKind::from_arg(bad), None, "{bad:?}");
        }
    }

    #[tokio::test]
    async fn stdin_lines_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = adb(dir.path(), "while read -r l; do echo \"out:$l\"; done");
        let mut s = adb.spawn_lines(vec!["x".into()], true).await.unwrap();
        s.send_line("echo hi").await.unwrap();
        assert_eq!(s.next_line().await.unwrap(), "out:echo hi");
        assert_eq!(aemu_testkit::scripts::argv(&log), ["-P", "5137", "x"]);
        s.kill().await;
    }

    #[tokio::test]
    async fn send_line_without_stdin_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        assert!(s.send_line("x").await.is_err());
    }

    #[tokio::test]
    async fn kill_ends_the_stream() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "exec sleep 600");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        let started = Instant::now();
        s.kill().await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(s.next_line().await, None);
    }

    #[tokio::test]
    async fn kill_does_not_wait_for_a_child_holding_the_pipes() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "echo up\nsleep 30 &\nwait");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        assert_eq!(s.next_line().await.unwrap(), "up");
        let started = Instant::now();
        s.kill().await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(s.next_line().await, None);
    }

    #[tokio::test]
    async fn end_of_stream_is_not_held_by_a_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "sleep 30 &\necho done");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        let started = Instant::now();
        assert_eq!(all(&mut s).await, ["done"]);
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[tokio::test]
    async fn send_line_to_a_child_that_never_reads_times_out_and_kills() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "exec sleep 600");
        let mut s = adb.spawn_lines(vec![], true).await.unwrap();
        s.set_write_timeout(Duration::from_millis(300));
        let big = "x".repeat(1024 * 1024);
        let started = Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(5), s.send_line(&big))
            .await
            .expect("send_line hung");
        assert!(matches!(r, Err(AdbError::Timeout)), "{r:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
        // The session is killed, not left with half a line written.
        assert_eq!(s.next_line().await, None);
        assert!(s.send_line("again").await.is_err());
    }

    fn pid_alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[tokio::test]
    async fn dropping_the_stream_kills_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let body = format!("echo $$ > '{}'\necho up\nexec sleep 600", pidfile.display());
        let (adb, _) = adb(dir.path(), &body);
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        assert_eq!(s.next_line().await.unwrap(), "up");
        let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_owned();
        assert!(pid_alive(&pid));
        drop(s);
        let started = Instant::now();
        while pid_alive(&pid) {
            assert!(started.elapsed() < Duration::from_secs(2), "child survived");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn a_flood_with_a_slow_consumer_loses_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "yes line | head -n 100000");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        let mut n = 0usize;
        while let Some(l) = s.next_line().await {
            assert_eq!(l, "line");
            n += 1;
            if n.is_multiple_of(10_000) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        assert_eq!(n, 100_000);
    }

    #[tokio::test]
    async fn the_exit_code_is_reported_after_the_output() {
        let dir = tempfile::tempdir().unwrap();
        let (three, _) = adb(dir.path(), "echo out\nexit 3");
        let mut s = three.spawn_lines(vec![], false).await.unwrap();
        assert_eq!(all(&mut s).await, ["out"]);
        assert_eq!(s.exit_code().await, Some(3));
        let (zero, _) = adb(dir.path(), "exit 0");
        let mut s = zero.spawn_lines(vec![], false).await.unwrap();
        assert_eq!(s.exit_code().await, Some(0));
    }

    #[tokio::test]
    async fn a_killed_child_has_no_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "exec sleep 600");
        let mut s = adb.spawn_lines(vec![], false).await.unwrap();
        s.kill().await;
        assert_eq!(s.exit_code().await, None);
    }

    #[tokio::test]
    async fn shell_lines_quotes_one_line_and_pipes_stdin() {
        let dir = tempfile::tempdir().unwrap();
        // The device's words arrive in $@ after "shell"; stdin is read.
        let (adb, log) = adb(dir.path(), "read -r l; echo \"$6 $7 in:$l\"");
        let mut s = adb
            .shell_lines("emulator-5554", &["sh", "-c", "a b"], true)
            .await
            .unwrap();
        s.send_line("secret").await.unwrap();
        assert_eq!(all(&mut s).await, ["sh -c in:secret"]);
        let argv = aemu_testkit::scripts::argv(&log);
        assert_eq!(
            argv,
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "shell",
                "'sh' '-c' 'a b'"
            ]
        );
        assert!(argv.iter().all(|a| !a.contains("secret")));
        assert!(matches!(
            adb.shell_lines("-x", &["id"], false).await,
            Err(AdbError::InvalidSerial)
        ));
    }

    #[tokio::test]
    async fn run_user_puts_the_serial_first_and_checks_it() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = adb(dir.path(), "");
        let args = ["install", "a b.apk"].map(OsString::from).to_vec();
        let mut s = adb.run_user("emulator-5554", args).await.unwrap();
        assert_eq!(all(&mut s).await, Vec::<String>::new());
        assert_eq!(
            aemu_testkit::scripts::argv(&log),
            ["-P", "5137", "-s", "emulator-5554", "install", "a b.apk"]
        );
        assert!(matches!(
            adb.run_user("-x", vec![]).await,
            Err(AdbError::InvalidSerial)
        ));
    }

    #[tokio::test]
    async fn read_capped_line_bounds_memory() {
        let data = vec![b'y'; 1_000_000];
        let mut r = BufReader::with_capacity(4096, &data[..]);
        let mut buf = Vec::new();
        let l = read_capped_line(&mut r, &mut buf, 100).await.unwrap();
        assert_eq!(l.unwrap().len(), 100 + 3);
        assert!(buf.capacity() < 10_000);
        assert_eq!(read_capped_line(&mut r, &mut buf, 100).await.unwrap(), None);
    }
}
