//! Bounded byte transports to one device command: `exec-in` (bytes on the
//! command's stdin) and a streamed `exec-out` reader that ends adb when it is
//! dropped. The device command is always ONE quoted line (see
//! [`crate::device_argv`]).

use std::ffi::OsString;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::process::{Child, ChildStdout};
use tokio::task::JoinHandle;

use crate::{
    Adb, AdbError, CappedOutput, Capture, DRAIN_GRACE, STDERR_IN_ERROR_CAP, device_argv, trim_to,
    validate_serial,
};

/// The most bytes [`Adb::exec_in`] sends.
pub const EXEC_IN_CAP: usize = 4 * 1024 * 1024;
/// The most of adb's stdout [`Adb::exec_in`] keeps.
const EXEC_IN_OUTPUT_CAP: usize = 64 * 1024;

/// Reads `reader` to its end, keeping at most `cap` bytes; whether more came.
async fn read_kept<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut truncated = false;
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => return (kept, truncated),
            Ok(n) => {
                let room = cap - kept.len();
                if n > room {
                    truncated = true;
                }
                kept.extend_from_slice(chunk.get(..n.min(room)).unwrap_or_default());
            }
        }
    }
}

impl Adb {
    /// Run `adb exec-in <line>`: `args` go to the device as ONE quoted line
    /// (see [`device_argv`]) and `bytes` go to the device command's stdin,
    /// which is closed after them. adb's stdout is kept up to 64 KiB. More
    /// than [`EXEC_IN_CAP`] bytes are refused with `TooLarge` before adb is
    /// started. A non-zero exit of adb is `Failed`, and so is an adb that
    /// stopped reading before it had every byte. The whole run is bounded by
    /// `timeout` (adb is killed when it passes).
    pub async fn exec_in(
        &self,
        serial: &str,
        args: &[&str],
        bytes: &[u8],
        timeout: Duration,
    ) -> Result<CappedOutput, AdbError> {
        validate_serial(serial)?;
        if bytes.len() > EXEC_IN_CAP {
            return Err(AdbError::TooLarge {
                limit: EXEC_IN_CAP as u64,
            });
        }
        let argv = device_argv(serial, "exec-in", args);
        let mut cmd = self.command(&argv);
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().map_err(AdbError::Spawn)?;
        let (Some(mut stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(AdbError::Spawn(std::io::Error::other("no pipes")));
        };
        let run = async {
            let write = async {
                let sent = stdin.write_all(bytes).await;
                let sent = match sent {
                    Ok(()) => stdin.shutdown().await,
                    Err(e) => Err(e),
                };
                // Closing stdin is what ends the device command's input.
                drop(stdin);
                sent
            };
            let io = async {
                let mut err = Capture::default();
                let (sent, (out, truncated), ()) = tokio::join!(
                    write,
                    read_kept(stdout, EXEC_IN_OUTPUT_CAP),
                    err.drain(stderr)
                );
                (sent, out, truncated, err.text())
            };
            tokio::pin!(io);
            let mut done = None;
            let status = tokio::select! {
                s = child.wait() => s,
                r = &mut io => {
                    done = Some(r);
                    child.wait().await
                }
            };
            let status = status.map_err(AdbError::Spawn)?;
            if done.is_none() {
                // adb exited: a daemon it started may hold the pipes open, so
                // the rest of its output gets only a short wait.
                done = tokio::time::timeout(DRAIN_GRACE, &mut io).await.ok();
            }
            let Some((sent, out, truncated, err)) = done else {
                return Err(AdbError::Failed {
                    code: status.code(),
                    stderr: "adb ended before it took every byte to send".to_owned(),
                });
            };
            if !status.success() {
                return Err(AdbError::Failed {
                    code: status.code(),
                    stderr: trim_to(err.trim(), STDERR_IN_ERROR_CAP),
                });
            }
            sent.map_err(|e| AdbError::Failed {
                code: status.code(),
                stderr: format!("adb stopped reading the bytes to send: {e}"),
            })?;
            Ok(CappedOutput {
                bytes: out,
                truncated,
            })
        };
        // The child is killed on drop, so a timeout ends it.
        tokio::time::timeout(timeout, run)
            .await
            .unwrap_or(Err(AdbError::Timeout))
    }

    /// Start `adb exec-out <line>` and give its stdout as a stream (see
    /// [`ExecOutStream`]). `args` go to the device as ONE quoted line.
    pub async fn exec_out_stream(
        &self,
        serial: &str,
        args: &[&str],
    ) -> Result<ExecOutStream, AdbError> {
        validate_serial(serial)?;
        let argv: Vec<OsString> = device_argv(serial, "exec-out", args);
        let mut child = self.command(&argv).spawn().map_err(AdbError::Spawn)?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(AdbError::Spawn(std::io::Error::other("no pipes")));
        };
        // stderr is drained as the bytes come, so adb never blocks on it.
        let stderr_task = tokio::spawn(async move {
            let mut err = Capture::default();
            err.drain(stderr).await;
            err.text()
        });
        Ok(ExecOutStream {
            pid: child.id(),
            child,
            stdout: Some(stdout),
            stderr: Some(stderr_task),
            timeout: self.timeout,
        })
    }
}

/// The stdout of one `adb exec-out` run, read as it comes. It owns the adb
/// child: dropping the stream kills adb (`kill_on_drop`);
/// [`finish`](Self::finish) waits for it and reports how it ended.
#[derive(Debug)]
pub struct ExecOutStream {
    child: Child,
    pid: Option<u32>,
    stdout: Option<ChildStdout>,
    stderr: Option<JoinHandle<String>>,
    timeout: Duration,
}

impl ExecOutStream {
    /// Process id of adb, if it was known at spawn.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Close the stream and wait for adb (at most the handle's timeout, then
    /// it is killed): `Ok` on exit 0, `Failed` with its stderr (at most
    /// 2 KiB) otherwise. Output not read yet is dropped, so adb that was
    /// still writing may end with an error.
    pub async fn finish(mut self) -> Result<(), AdbError> {
        self.stdout = None;
        let status = match tokio::time::timeout(self.timeout, self.child.wait()).await {
            Ok(status) => status.map_err(AdbError::Spawn)?,
            Err(_) => {
                let _ = self.child.kill().await;
                return Err(AdbError::Timeout);
            }
        };
        if status.success() {
            return Ok(());
        }
        let stderr = match self.stderr.take() {
            // A grandchild may hold stderr open: wait only a moment.
            Some(task) => match tokio::time::timeout(DRAIN_GRACE, task).await {
                Ok(Ok(text)) => text,
                _ => String::new(),
            },
            None => String::new(),
        };
        Err(AdbError::Failed {
            code: status.code(),
            stderr: trim_to(stderr.trim(), STDERR_IN_ERROR_CAP),
        })
    }
}

impl AsyncRead for ExecOutStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.stdout.as_mut() {
            Some(out) => Pin::new(out).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl Drop for ExecOutStream {
    fn drop(&mut self) {
        // The child itself is killed by `kill_on_drop`.
        if let Some(task) = self.stderr.take() {
            task.abort();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{Adb, AdbError};
    use aemu_testkit::scripts::{argv, fake_adb, fake_adb_recording_stdin};
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    use tokio::io::AsyncReadExt;

    const S: &str = "emulator-5554";
    const T: Duration = Duration::from_secs(20);

    fn adb_at(bin: std::path::PathBuf) -> Adb {
        Adb::new(bin, 5137, vec![])
    }

    #[tokio::test]
    async fn exec_in_sends_one_line_and_the_bytes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, log, stdin) = fake_adb_recording_stdin(tmp.path(), "");
        let adb = adb_at(bin);
        let out = adb
            .exec_in(
                S,
                &["sh", "-c", "cat > \"$1\"", "sh", "/data/local/tmp/x"],
                &[0, 255, 10],
                T,
            )
            .await
            .expect("sent");
        assert!(out.bytes.is_empty());
        assert!(!out.truncated);
        assert_eq!(
            argv(&log),
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "exec-in",
                "'sh' '-c' 'cat > \"$1\"' 'sh' '/data/local/tmp/x'"
            ]
        );
        assert_eq!(std::fs::read(&stdin).expect("stdin kept"), [0, 255, 10]);
    }

    #[tokio::test]
    async fn exec_in_line_keeps_quotes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let words = tmp.path().join("words");
        // The fake prints the device command's words (quotes removed as the
        // device shell removes them), NUL-ended.
        let body = format!(
            r#"while [ $# -gt 0 ]; do s=$1; shift; [ "$s" = exec-in ] && break; done
printf '%s\000' "$@" > '{}'"#,
            words.display()
        );
        let (bin, log, _) = fake_adb_recording_stdin(tmp.path(), &body);
        let adb = adb_at(bin);
        let path = "/sdcard/it's $(reboot)";
        adb.exec_in(S, &["sh", "-c", "cat > \"$1\"", "sh", path], b"x", T)
            .await
            .expect("sent");
        let got = std::fs::read_to_string(&words).expect("words");
        let got: Vec<&str> = got.split('\0').collect();
        assert_eq!(got, ["sh", "-c", "cat > \"$1\"", "sh", path, ""]);
        // A real `sh` parses the logged line into the same words, and the
        // path is one argument whose last part is `it's $(reboot)`. No PATH,
        // so nothing could run even if the quoting were wrong.
        let line = argv(&log).pop().expect("line");
        let out = std::process::Command::new("/bin/sh")
            .env_clear()
            .env("PATH", "/nonexistent")
            .arg("-c")
            .arg(format!("printf '%s\\000' {line}"))
            .stderr(Stdio::null())
            .output()
            .expect("sh");
        let parsed = String::from_utf8(out.stdout).expect("utf8");
        let parsed: Vec<&str> = parsed.split('\0').collect();
        assert_eq!(parsed, ["sh", "-c", "cat > \"$1\"", "sh", path, ""]);
        assert_eq!(path.rsplit_once('/').map(|p| p.1), Some("it's $(reboot)"));
    }

    #[tokio::test]
    async fn exec_in_over_cap_is_refused_before_spawn() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, log, stdin) = fake_adb_recording_stdin(tmp.path(), "");
        let adb = adb_at(bin);
        let big = vec![7u8; 4 * 1024 * 1024 + 1];
        let err = adb
            .exec_in(S, &["sh", "-c", "cat > \"$1\"", "sh", "/sdcard/a"], &big, T)
            .await
            .expect_err("too large");
        assert!(
            matches!(err, AdbError::TooLarge { limit: 4_194_304 }),
            "{err:?}"
        );
        assert_eq!(EXEC_IN_CAP, 4_194_304);
        assert!(argv(&log).is_empty(), "no spawn");
        assert!(!stdin.exists());
        // Exactly the cap goes through, intact, while adb writes a lot to
        // stderr before it reads (both pipes are drained as the bytes go).
        let tmp = tempfile::tempdir().expect("tempdir");
        let got = tmp.path().join("got");
        let (bin, _) = fake_adb(
            tmp.path(),
            &format!("head -c 300000 /dev/zero >&2; cat > '{}'", got.display()),
        );
        let adb = adb_at(bin);
        let exact: Vec<u8> = (0..EXEC_IN_CAP).map(|i| (i % 251) as u8).collect();
        adb.exec_in(
            S,
            &["sh", "-c", "cat > \"$1\"", "sh", "/sdcard/a"],
            &exact,
            T,
        )
        .await
        .expect("sent");
        assert!(std::fs::read(&got).expect("got") == exact);
    }

    #[tokio::test]
    async fn exec_in_keeps_64_kib_of_output_and_reports_failure() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, _) = fake_adb(tmp.path(), "cat > /dev/null; head -c 100000 /dev/zero");
        let out = adb_at(bin)
            .exec_in(S, &["true"], b"abc", T)
            .await
            .expect("ran");
        assert_eq!(out.bytes.len(), 64 * 1024);
        assert!(out.truncated);
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, _) = fake_adb(
            tmp.path(),
            "cat > /dev/null; echo 'error: closed' >&2; exit 1",
        );
        let err = adb_at(bin)
            .exec_in(S, &["true"], b"abc", T)
            .await
            .expect_err("failed");
        assert!(
            matches!(&err, AdbError::Failed { code: Some(1), stderr } if stderr == "error: closed"),
            "{err:?}"
        );
        // adb that never reads its input and never ends: the timeout.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, _) = fake_adb(tmp.path(), "exec sleep 600");
        let started = Instant::now();
        let err = adb_at(bin)
            .exec_in(
                S,
                &["true"],
                &[1u8; 1024 * 1024],
                Duration::from_millis(500),
            )
            .await
            .expect_err("timed out");
        assert!(matches!(err, AdbError::Timeout), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn exec_out_stream_reads_all_bytes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src");
        let data: Vec<u8> = (0..1024 * 1024).map(|i| (i * 7 % 256) as u8).collect();
        std::fs::write(&src, &data).expect("write");
        let (bin, log) = fake_adb(tmp.path(), &format!("cat '{}'", src.display()));
        let adb = adb_at(bin);
        let mut s = adb
            .exec_out_stream(S, &["dd", "if=/sdcard/a b", "bs=4096"])
            .await
            .expect("stream");
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.expect("read");
        assert!(got == data, "{} bytes", got.len());
        s.finish().await.expect("exit 0");
        assert_eq!(
            argv(&log),
            [
                "-P",
                "5137",
                "-s",
                "emulator-5554",
                "exec-out",
                "'dd' 'if=/sdcard/a b' 'bs=4096'"
            ]
        );
    }

    fn pid_alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[tokio::test]
    async fn dropping_the_stream_kills_adb() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pidfile = tmp.path().join("pid");
        let body = format!("echo $$ > '{}'\necho up\nexec sleep 600", pidfile.display());
        let (bin, _) = fake_adb(tmp.path(), &body);
        let mut s = adb_at(bin)
            .exec_out_stream(S, &["cat", "/sdcard/a"])
            .await
            .expect("stream");
        let mut up = [0u8; 3];
        s.read_exact(&mut up).await.expect("up");
        assert_eq!(&up, b"up\n");
        let pid = std::fs::read_to_string(&pidfile).expect("pid");
        let pid = pid.trim().to_owned();
        assert!(pid_alive(&pid));
        assert_eq!(s.pid().map(|p| p.to_string()), Some(pid.clone()));
        drop(s);
        let started = Instant::now();
        while pid_alive(&pid) {
            assert!(started.elapsed() < Duration::from_secs(2), "adb survived");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn finish_reports_exit_code() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, _) = fake_adb(
            tmp.path(),
            "printf part; head -c 5000 /dev/zero | tr '\\000' e >&2; exit 3",
        );
        let mut s = adb_at(bin)
            .exec_out_stream(S, &["cat", "/sdcard/a"])
            .await
            .expect("stream");
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.expect("read");
        assert_eq!(got, b"part");
        let err = s.finish().await.expect_err("exit 3");
        match err {
            AdbError::Failed { code, stderr } => {
                assert_eq!(code, Some(3));
                assert_eq!(stderr.len(), 2048);
                assert!(stderr.bytes().all(|b| b == b'e'));
            }
            other => panic!("{other:?}"),
        }
        // A bad serial never spawns.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, log) = fake_adb(tmp.path(), "");
        let adb = adb_at(bin);
        assert!(matches!(
            adb.exec_out_stream("-x", &["cat"]).await,
            Err(AdbError::InvalidSerial)
        ));
        assert!(matches!(
            adb.exec_in("-x", &["cat"], b"", T).await,
            Err(AdbError::InvalidSerial)
        ));
        assert!(argv(&log).is_empty());
    }
}
