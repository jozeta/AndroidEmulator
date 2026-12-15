//! An interactive device shell on a pseudo-terminal.
//!
//! adb only forwards the window size (and so a resize) of a *real* terminal,
//! so the adb client runs under a local pseudo-terminal of our own
//! (`portable-pty`: openpty on macOS and Linux, ConPTY on Windows). The adb
//! client then sees a tty, allocates a PTY on the device (`shell -t -t`) and
//! forwards every size change we make on the local PTY. The bytes are passed
//! through untouched: the caller owns the terminal emulation.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::mpsc;

use crate::{Adb, AdbError, ROUTING_VARS, validate_serial};

/// The largest terminal grid the shell is given.
pub const MAX_ROWS: u16 = 200;
/// See [`MAX_ROWS`].
pub const MAX_COLS: u16 = 500;
/// The most bytes one write to the shell may carry.
pub const MAX_WRITE: usize = 64 * 1024;

const READ_CHUNK: usize = 8192;
const CHANNEL_CAPACITY: usize = 64;
/// A write the shell doesn't take within this long is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// A shell that still isn't reading this long after the first dropped write
/// is ended.
const STALL_LIMIT: Duration = Duration::from_secs(10);
/// How long a child that was sent the hangup gets before it is killed outright.
const KILL_GRACE: Duration = Duration::from_secs(2);

type Writer = Box<dyn Write + Send>;

/// What happened to a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteStatus {
    /// The shell took the input.
    Written,
    /// The shell isn't reading input: this input was dropped.
    Stalled,
}

/// A running `adb shell` on a local pseudo-terminal.
pub struct PtySession {
    rx: mpsc::Receiver<Vec<u8>>,
    writer: Option<Writer>,
    master: Option<Box<dyn MasterPty + Send>>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    child: Option<Box<dyn Child + Send + Sync>>,
    write_timeout: Duration,
    stall_limit: Duration,
    /// A write the shell hasn't taken yet, and when it first stalled.
    stalled: Option<(WriteJob, Instant)>,
}

/// How many threads are ending adb clients (see [`wait_for_reapers`]). A
/// count, not a list of handles: every caller waits for all of them, so one
/// caller can't take away what another is waiting for.
static ACTIVE_REAPERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Counts a reaper thread down when it ends, however it ends.
struct ReaperGuard;

impl Drop for ReaperGuard {
    fn drop(&mut self) {
        ACTIVE_REAPERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Waits up to `max` for the threads that are ending adb clients, so a child
/// that ignored the hangup is still killed when the app quits right after.
/// Blocks: call it off the async runtime.
pub fn wait_for_reapers(max: Duration) {
    let end = Instant::now() + max;
    while ACTIVE_REAPERS.load(std::sync::atomic::Ordering::SeqCst) > 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// SIGKILL for `pid` with the system's `kill` (no libc here; the absolute
/// path first, so a `PATH` entry can't stand in for it).
#[cfg(unix)]
fn sigkill(pid: u32) {
    let pid = pid.to_string();
    let run = |program: &str| {
        std::process::Command::new(program)
            .args(["-KILL", &pid])
            .stderr(std::process::Stdio::null())
            .status()
    };
    let result = if std::path::Path::new("/bin/kill").exists() {
        run("/bin/kill")
    } else {
        run("kill")
    };
    if !result.is_ok_and(|s| s.success()) {
        tracing::warn!("couldn't kill the adb client {pid} that ignored the hangup");
    }
}

type WriteJob = tokio::task::JoinHandle<(Writer, std::io::Result<()>)>;

impl std::fmt::Debug for PtySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PtySession")
    }
}

fn size(rows: u16, cols: u16) -> PtySize {
    PtySize {
        rows: rows.clamp(1, MAX_ROWS),
        cols: cols.clamp(1, MAX_COLS),
        pixel_width: 0,
        pixel_height: 0,
    }
}

fn io_err(e: impl std::fmt::Display) -> AdbError {
    AdbError::Io(std::io::Error::other(e.to_string()))
}

impl Adb {
    /// An interactive device shell with a pseudo-terminal: `adb -P <port> -s
    /// <serial> shell -t -t -e none` under a local PTY of `rows` x `cols`
    /// (clamped to [`MAX_ROWS`] x [`MAX_COLS`]). `-e none` turns off adb's
    /// `~.` escape, so every typed byte reaches the device.
    pub async fn shell_pty(
        &self,
        serial: &str,
        rows: u16,
        cols: u16,
    ) -> Result<PtySession, AdbError> {
        validate_serial(serial)?;
        let pair = native_pty_system()
            .openpty(size(rows, cols))
            .map_err(io_err)?;
        let mut cmd = CommandBuilder::new(&self.bin);
        for var in ROUTING_VARS {
            cmd.env_remove(var);
        }
        cmd.env("TERM", "xterm-256color");
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        cmd.arg("-P");
        cmd.arg(self.port.to_string());
        for a in ["-s", serial, "shell", "-t", "-t", "-e", "none"] {
            cmd.arg(a);
        }
        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| AdbError::Spawn(std::io::Error::other(e.to_string())))?;
        // The slave end must not stay open here, or the output never ends.
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader().map_err(io_err)?;
        let writer = pair.master.take_writer().map_err(io_err)?;
        let (tx, rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; READ_CHUNK];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(PtySession {
            rx,
            writer: Some(writer),
            master: Some(pair.master),
            killer: child.clone_killer(),
            child: Some(child),
            write_timeout: WRITE_TIMEOUT,
            stall_limit: STALL_LIMIT,
            stalled: None,
        })
    }
}

impl PtySession {
    /// The next chunk of terminal output, or `None` once the shell has ended.
    pub async fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    /// Output that is already waiting, without waiting for more.
    pub fn try_chunk(&mut self) -> Option<Vec<u8>> {
        self.rx.try_recv().ok()
    }

    /// Writes `bytes` (at most [`MAX_WRITE`]) to the shell's input.
    ///
    /// A write the shell doesn't take within the write timeout is dropped
    /// ([`WriteStatus::Stalled`]) and so is every later one while the shell
    /// still doesn't read; the session lives on. One that is still stalled
    /// when the stall limit has passed ends the session (`Err(Timeout)`).
    pub async fn write(&mut self, bytes: &[u8]) -> Result<WriteStatus, AdbError> {
        if bytes.len() > MAX_WRITE {
            return Err(io_err("too much input at once"));
        }
        if let Some((job, since)) = self.stalled.take() {
            if !job.is_finished() {
                if since.elapsed() >= self.stall_limit {
                    job.abort();
                    self.kill().await;
                    return Err(AdbError::Timeout);
                }
                self.stalled = Some((job, since));
                return Ok(WriteStatus::Stalled);
            }
            // The shell read again: take the writer back.
            match job.await {
                Ok((writer, Ok(()))) => self.writer = Some(writer),
                Ok((_, Err(e))) => return Err(AdbError::Io(e)),
                Err(e) => return Err(io_err(e)),
            }
        }
        let Some(mut writer) = self.writer.take() else {
            return Err(AdbError::Io(std::io::ErrorKind::NotConnected.into()));
        };
        let data = bytes.to_vec();
        let mut job = tokio::task::spawn_blocking(move || {
            let r = writer.write_all(&data).and_then(|()| writer.flush());
            (writer, r)
        });
        match tokio::time::timeout(self.write_timeout, &mut job).await {
            Ok(Ok((writer, Ok(())))) => {
                self.writer = Some(writer);
                Ok(WriteStatus::Written)
            }
            Ok(Ok((_, Err(e)))) => Err(AdbError::Io(e)),
            Ok(Err(e)) => Err(io_err(e)),
            Err(_) => {
                self.stalled = Some((job, Instant::now()));
                Ok(WriteStatus::Stalled)
            }
        }
    }

    /// Resizes the terminal; adb forwards the new size to the device.
    pub fn resize(&self, rows: u16, cols: u16) -> Result<(), AdbError> {
        match &self.master {
            Some(m) => m.resize(size(rows, cols)).map_err(io_err),
            None => Err(AdbError::Io(std::io::ErrorKind::NotConnected.into())),
        }
    }

    /// How long a [`write`](Self::write) may take (default 5 s) and how long
    /// a stall may last before the session is ended (default 10 s).
    pub fn set_write_limits(&mut self, timeout: Duration, stall: Duration) {
        self.write_timeout = timeout;
        self.stall_limit = stall;
    }

    /// Ends the adb client (the device shell ends with it).
    pub async fn kill(&mut self) {
        self.writer = None;
        self.stalled = None;
        self.master = None;
        self.end_child();
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
    }

    /// Whether dropping the session still has a child to end. Once the child
    /// was handed to its reaper its process id may be reused, so it is never
    /// signalled again.
    fn should_signal_on_drop(&self) -> bool {
        self.child.is_some()
    }

    /// Hangs the child up and hands it to a thread that reaps it, ending it
    /// outright if it hasn't gone after [`KILL_GRACE`].
    fn end_child(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let _ = self.killer.kill();
        // Off the runtime: waiting blocks. Counted before it starts, so that
        // quitting can wait for it (see `wait_for_reapers`).
        ACTIVE_REAPERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guard = ReaperGuard;
        std::thread::spawn(move || {
            let _guard = guard;
            let end = Instant::now() + KILL_GRACE;
            while Instant::now() < end {
                if !matches!(child.try_wait(), Ok(None)) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            // The child ignored the hangup. It isn't reaped yet, so its
            // process id is still its own.
            #[cfg(unix)]
            if let Some(pid) = child.process_id() {
                sigkill(pid);
            }
            let _ = child.wait();
        });
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        if self.should_signal_on_drop() {
            self.end_child();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::Path;

    fn adb(dir: &Path, body: &str) -> (Adb, std::path::PathBuf) {
        let (bin, log) = aemu_testkit::scripts::fake_adb(dir, body);
        (Adb::new(bin, 5137, vec![]), log)
    }

    /// Reads output until `needle` shows up (or the stream ends / 5 s pass).
    async fn until(s: &mut PtySession, needle: &str) -> String {
        let mut text = String::new();
        let end = Instant::now() + Duration::from_secs(5);
        while !text.contains(needle) && Instant::now() < end {
            match tokio::time::timeout(Duration::from_millis(500), s.next_chunk()).await {
                Ok(Some(c)) => text.push_str(&String::from_utf8_lossy(&c)),
                Ok(None) => break,
                Err(_) => {}
            }
        }
        text
    }

    #[tokio::test]
    async fn the_shell_gets_a_pty_and_the_flags_for_one() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, log) = adb(
            dir.path(),
            "if [ -t 0 ] && [ -t 1 ]; then echo istty; fi\necho \"term=$TERM\"; stty size",
        );
        let mut s = adb.shell_pty("emulator-5554", 30, 100).await.unwrap();
        let out = until(&mut s, "30 100").await;
        assert!(out.contains("istty"), "{out:?}");
        assert!(out.contains("term=xterm-256color"), "{out:?}");
        assert!(out.contains("30 100"), "the first size: {out:?}");
        assert_eq!(
            aemu_testkit::scripts::argv(&log).join(" "),
            "-P 5137 -s emulator-5554 shell -t -t -e none"
        );
    }

    #[tokio::test]
    async fn bytes_go_in_and_out_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(
            dir.path(),
            "stty raw -echo\necho ready\nhead -c 4 | od -An -tx1",
        );
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "ready").await;
        s.write(&[0x03, 0x1b, b'[', b'A']).await.unwrap();
        let out = until(&mut s, "41").await;
        let squeezed: String = out.split_whitespace().collect();
        assert!(squeezed.contains("031b5b41"), "{out:?}");
        s.kill().await;
    }

    #[tokio::test]
    async fn resize_reaches_the_child_as_a_window_change() {
        let dir = tempfile::tempdir().unwrap();
        let body = "trap 'echo size=$(stty size)' WINCH\necho ready\nwhile :; do sleep 0.05; done";
        let (adb, _) = adb(dir.path(), body);
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "ready").await;
        s.resize(40, 132).unwrap();
        let out = until(&mut s, "size=40 132").await;
        assert!(out.contains("size=40 132"), "{out:?}");
        // Sizes are capped.
        s.resize(5_000, 5_000).unwrap();
        let out = until(&mut s, "size=200 500").await;
        assert!(out.contains("size=200 500"), "{out:?}");
        s.kill().await;
    }

    #[tokio::test]
    async fn the_stream_ends_when_the_child_exits() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "echo bye");
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        let mut all = String::new();
        while let Ok(Some(c)) = tokio::time::timeout(Duration::from_secs(5), s.next_chunk()).await {
            all.push_str(&String::from_utf8_lossy(&c));
        }
        assert!(all.contains("bye"), "{all:?}");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), s.next_chunk())
                .await
                .expect("the stream ended"),
            None
        );
    }

    #[tokio::test]
    async fn kill_ends_the_session_and_is_quick() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "exec sleep 600");
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        let started = Instant::now();
        s.kill().await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(s.next_chunk().await, None);
        assert!(s.write(b"x").await.is_err());
    }

    #[tokio::test]
    async fn a_write_that_never_drains_is_dropped_and_the_session_lives() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "stty raw -echo\necho ready\nexec sleep 600");
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "ready").await;
        s.set_write_limits(Duration::from_millis(300), Duration::from_secs(30));
        assert_eq!(stall(&mut s).await, WriteStatus::Stalled);
        // Still stalled: more input is dropped at once, the session lives.
        let started = Instant::now();
        assert_eq!(s.write(b"y").await.unwrap(), WriteStatus::Stalled);
        assert!(started.elapsed() < Duration::from_millis(250));
        assert!(s.resize(30, 90).is_ok());
        s.kill().await;
    }

    /// Writes until the shell (which never reads) stops accepting input.
    async fn stall(s: &mut PtySession) -> WriteStatus {
        let big = vec![b'x'; MAX_WRITE];
        for _ in 0..80 {
            match s.write(&big).await.unwrap() {
                WriteStatus::Written => {}
                stalled => return stalled,
            }
        }
        panic!("the write never stalled");
    }

    #[tokio::test]
    async fn a_stall_that_lasts_ends_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "stty raw -echo\necho ready\nexec sleep 600");
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "ready").await;
        s.set_write_limits(Duration::from_millis(200), Duration::from_millis(500));
        assert_eq!(stall(&mut s).await, WriteStatus::Stalled);
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(matches!(s.write(b"y").await, Err(AdbError::Timeout)));
        assert_eq!(s.next_chunk().await, None);
    }

    #[tokio::test]
    async fn a_shell_that_starts_reading_again_gets_input_again() {
        let dir = tempfile::tempdir().unwrap();
        // Doesn't read for a while, then drains everything.
        let (adb, _) = adb(
            dir.path(),
            "stty raw -echo\necho ready\nsleep 1.5\ncat > /dev/null",
        );
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "ready").await;
        s.set_write_limits(Duration::from_millis(300), Duration::from_secs(30));
        assert_eq!(stall(&mut s).await, WriteStatus::Stalled);
        let end = Instant::now() + Duration::from_secs(10);
        let mut status = WriteStatus::Stalled;
        while status == WriteStatus::Stalled && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(200)).await;
            status = s.write(b"z").await.unwrap();
        }
        assert_eq!(status, WriteStatus::Written);
        s.kill().await;
    }

    #[tokio::test]
    async fn an_oversized_write_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "exec sleep 600");
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        assert!(s.write(&vec![b'x'; MAX_WRITE + 1]).await.is_err());
        s.kill().await;
    }

    #[tokio::test]
    async fn a_bad_serial_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "");
        assert!(matches!(
            adb.shell_pty("-e", 24, 80).await,
            Err(AdbError::InvalidSerial)
        ));
    }

    fn alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    async fn ignoring_hangup(dir: &Path) -> (PtySession, String) {
        let pidfile = dir.join("pid");
        let body = format!(
            "trap '' HUP\necho $$ > '{}'\necho up\ni=0\nwhile [ $i -lt 60 ] && kill -0 $PPID 2>/dev/null; do sleep 1; i=$((i+1)); done",
            pidfile.display()
        );
        let (adb, _) = adb(dir, &body);
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "up").await;
        let pid = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .to_string();
        assert!(alive(&pid));
        (s, pid)
    }

    async fn gone_within(pid: &str, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while alive(pid) && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        !alive(pid)
    }

    #[tokio::test]
    async fn a_child_that_ignores_the_hangup_is_ended_after_a_grace_period() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, pid) = ignoring_hangup(dir.path()).await;
        s.kill().await;
        assert!(gone_within(&pid, 6).await, "survived kill");
    }

    #[tokio::test]
    async fn dropping_a_session_whose_child_ignores_the_hangup_ends_it_too() {
        let dir = tempfile::tempdir().unwrap();
        let (s, pid) = ignoring_hangup(dir.path()).await;
        drop(s);
        assert!(gone_within(&pid, 6).await, "survived drop");
    }

    #[tokio::test]
    async fn killing_a_stalled_session_forgets_the_stuck_write() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "stty raw -echo\necho ready\nexec sleep 600");
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "ready").await;
        s.set_write_limits(Duration::from_millis(200), Duration::from_secs(30));
        assert_eq!(stall(&mut s).await, WriteStatus::Stalled);
        assert!(s.stalled.is_some());
        s.kill().await;
        assert!(s.stalled.is_none());
    }

    #[tokio::test]
    async fn quitting_waits_for_the_kill_of_a_child_that_ignores_the_hangup() {
        let dir = tempfile::tempdir().unwrap();
        let (s, pid) = ignoring_hangup(dir.path()).await;
        drop(s);
        assert!(alive(&pid));
        let started = Instant::now();
        tokio::task::spawn_blocking(|| wait_for_reapers(Duration::from_millis(2500)))
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(2600));
        assert!(!alive(&pid), "still running after the wait");
    }

    #[tokio::test]
    async fn a_session_that_was_killed_has_nothing_left_to_signal_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "exec sleep 600");
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        assert!(s.should_signal_on_drop());
        s.kill().await;
        assert!(!s.should_signal_on_drop());
    }

    #[tokio::test]
    async fn dropping_the_session_kills_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let body = format!("echo $$ > '{}'\necho up\nexec sleep 600", pidfile.display());
        let (adb, _) = adb(dir.path(), &body);
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "up").await;
        let pid = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .to_string();
        let alive = |pid: &str| {
            std::process::Command::new("kill")
                .args(["-0", pid])
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        assert!(alive(&pid));
        drop(s);
        let end = Instant::now() + Duration::from_secs(3);
        while alive(&pid) && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!alive(&pid), "the adb client outlived its session");
    }
}
