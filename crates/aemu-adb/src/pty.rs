//! An interactive device shell on a pseudo-terminal.
//!
//! adb only forwards the window size (and so a resize) of a *real* terminal,
//! so the adb client runs under a local pseudo-terminal of our own
//! (`portable-pty`: openpty on macOS and Linux, ConPTY on Windows). The adb
//! client then sees a tty, allocates a PTY on the device (`shell -t -t`) and
//! forwards every size change we make on the local PTY. The bytes are passed
//! through untouched: the caller owns the terminal emulation.

use std::io::{Read, Write};
use std::time::Duration;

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
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

type Writer = Box<dyn Write + Send>;

/// A running `adb shell` on a local pseudo-terminal.
pub struct PtySession {
    rx: mpsc::Receiver<Vec<u8>>,
    writer: Option<Writer>,
    master: Option<Box<dyn MasterPty + Send>>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    child: Option<Box<dyn Child + Send + Sync>>,
    write_timeout: Duration,
}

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

    /// Writes `bytes` (at most [`MAX_WRITE`]) to the shell's input. A write
    /// that doesn't finish in time kills the session.
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), AdbError> {
        if bytes.len() > MAX_WRITE {
            return Err(io_err("too much input at once"));
        }
        let Some(mut writer) = self.writer.take() else {
            return Err(AdbError::Io(std::io::ErrorKind::NotConnected.into()));
        };
        let data = bytes.to_vec();
        let job = tokio::task::spawn_blocking(move || {
            let r = writer.write_all(&data).and_then(|()| writer.flush());
            (writer, r)
        });
        match tokio::time::timeout(self.write_timeout, job).await {
            Ok(Ok((writer, Ok(())))) => {
                self.writer = Some(writer);
                Ok(())
            }
            Ok(Ok((_, Err(e)))) => Err(AdbError::Io(e)),
            Ok(Err(e)) => Err(io_err(e)),
            Err(_) => {
                self.kill().await;
                Err(AdbError::Timeout)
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

    /// How long [`write`](Self::write) may take (default 5 s).
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write_timeout = timeout;
    }

    /// Kills the adb client (the device shell ends with it).
    pub async fn kill(&mut self) {
        self.writer = None;
        let _ = self.killer.kill();
        self.master = None;
        if let Some(mut child) = self.child.take() {
            // Reaped off the runtime: `wait` blocks.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        let _ = self.killer.kill();
        if let Some(mut child) = self.child.take() {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Instant;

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
    async fn a_write_that_never_drains_times_out_and_kills() {
        let dir = tempfile::tempdir().unwrap();
        let (adb, _) = adb(dir.path(), "stty raw -echo\necho ready\nexec sleep 600");
        let mut s = adb.shell_pty("emulator-5554", 24, 80).await.unwrap();
        until(&mut s, "ready").await;
        s.set_write_timeout(Duration::from_millis(300));
        let big = vec![b'x'; MAX_WRITE];
        let mut result = Ok(());
        for _ in 0..40 {
            result = s.write(&big).await;
            if result.is_err() {
                break;
            }
        }
        assert!(matches!(result, Err(AdbError::Timeout)), "{result:?}");
        assert_eq!(s.next_chunk().await, None);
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
