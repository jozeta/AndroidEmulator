//! Spawning and supervising the emulator process.

use crate::discovery::scan_entries;
use crate::{DiscoveryInfo, LaunchOptions};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

const TAIL_LINES: usize = 50;
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const TERM_GRACE: Duration = Duration::from_secs(5);
/// Discovery files may carry coarse timestamps; allow this much slack.
const MTIME_SLACK: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    Stopped,
    Starting,
    Booting,
    Running,
    Stopping,
    Failed(String),
}

#[derive(Debug, thiserror::Error)]
pub enum EmuError {
    #[error("could not start the emulator: {0}")]
    Spawn(std::io::Error),
    #[error("the emulator exited early (code {code:?}): {stderr_tail}")]
    ExitedEarly {
        code: Option<i32>,
        stderr_tail: String,
    },
    #[error("the emulator did not become ready in time")]
    Timeout,
}

type Tail = Arc<Mutex<VecDeque<String>>>;

/// A running emulator launcher process. Output (stdout and stderr) goes into a
/// ring buffer of the last 50 lines. Must be spawned inside a tokio runtime.
pub struct EmulatorProcess {
    child: Child,
    pid: u32,
    avd_id: String,
    avd_home: Option<PathBuf>,
    spawned_at: SystemTime,
    tail: Tail,
    readers: Vec<JoinHandle<()>>,
}

fn pump<R: AsyncRead + Unpin + Send + 'static>(stream: R, tail: Tail) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stream);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).trim_end().to_string();
                    let mut q = tail.lock().unwrap_or_else(|e| e.into_inner());
                    if q.len() == TAIL_LINES {
                        q.pop_front();
                    }
                    q.push_back(line);
                }
            }
        }
    })
}

impl EmulatorProcess {
    /// Starts `emulator_bin` with `opts` and `env` added to the environment.
    /// The directory in `ANDROID_AVD_HOME` (from `env`) is the one the
    /// emulator's AVD must live in for `wait_ready` to accept it.
    pub fn spawn(
        emulator_bin: &Path,
        opts: &LaunchOptions,
        env: &[(OsString, OsString)],
    ) -> Result<EmulatorProcess, EmuError> {
        let mut cmd = Command::new(emulator_bin);
        cmd.args(opts.args())
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Own process group so `kill` reaches the qemu children as well.
        #[cfg(unix)]
        cmd.process_group(0);
        let spawned_at = SystemTime::now();
        let mut child = cmd.spawn().map_err(EmuError::Spawn)?;
        let pid = child.id().ok_or_else(|| {
            EmuError::Spawn(std::io::Error::other("the emulator exited immediately"))
        })?;
        let tail: Tail = Arc::default();
        let mut readers = Vec::new();
        if let Some(out) = child.stdout.take() {
            readers.push(pump(out, tail.clone()));
        }
        if let Some(err) = child.stderr.take() {
            readers.push(pump(err, tail.clone()));
        }
        let avd_home = env
            .iter()
            .find(|(k, _)| k == "ANDROID_AVD_HOME")
            .map(|(_, v)| PathBuf::from(v));
        Ok(EmulatorProcess {
            child,
            pid,
            avd_id: opts.avd_id.clone(),
            avd_home,
            spawned_at,
            tail,
            readers,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    /// The last captured output lines, oldest first.
    pub fn output_tail(&self) -> String {
        let q = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        q.iter().cloned().collect::<Vec<_>>().join("\n")
    }

    /// Waits for the emulator to publish its discovery file. The launcher may
    /// start qemu under a different pid, so the file is matched on the AVD id,
    /// an AVD folder inside our AVD home and a creation time after the spawn;
    /// the returned info carries the pid of the process that wrote it.
    pub async fn wait_ready(
        &mut self,
        discovery_dirs: &[PathBuf],
        timeout: Duration,
    ) -> Result<DiscoveryInfo, EmuError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let not_before = self
            .spawned_at
            .checked_sub(MTIME_SLACK)
            .unwrap_or(self.spawned_at);
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                // Let the readers drain the pipes, but do not hang on
                // grandchildren that keep them open.
                for r in self.readers.drain(..) {
                    let _ = tokio::time::timeout(Duration::from_secs(1), r).await;
                }
                return Err(EmuError::ExitedEarly {
                    code: status.code(),
                    stderr_tail: self.output_tail(),
                });
            }
            if let Some(home) = &self.avd_home {
                let found = scan_entries(discovery_dirs, home).into_iter().find(|e| {
                    e.info.avd_id.as_deref() == Some(self.avd_id.as_str())
                        && e.modified.is_some_and(|m| m >= not_before)
                });
                if let Some(e) = found {
                    return Ok(e.info);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(EmuError::Timeout);
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    /// Stops the emulator: SIGTERM to the whole process group, SIGKILL after
    /// 5 seconds (Windows: terminate the process).
    pub async fn kill(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        #[cfg(unix)]
        {
            self.signal_group(libc::SIGTERM);
            if tokio::time::timeout(TERM_GRACE, self.child.wait())
                .await
                .is_err()
            {
                tracing::warn!(pid = self.pid, "emulator ignored SIGTERM, sending SIGKILL");
                self.signal_group(libc::SIGKILL);
                let _ = self.child.wait().await;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self.child.start_kill();
            if tokio::time::timeout(TERM_GRACE, self.child.wait())
                .await
                .is_err()
            {
                tracing::warn!(pid = self.pid, "emulator did not exit after terminate");
            }
        }
    }

    #[cfg(unix)]
    fn signal_group(&self, sig: i32) {
        if let Ok(pgid) = i32::try_from(self.pid) {
            // SAFETY: plain signal delivery to the process group we created.
            unsafe {
                libc::kill(-pgid, sig);
            }
        }
    }

    /// The exit code if the process has exited (-1 when killed by a signal).
    pub fn has_exited(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            _ => None,
        }
    }
}
