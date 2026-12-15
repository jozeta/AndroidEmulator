//! Spawning and supervising the emulator process.

use crate::discovery::scan_entries;
use crate::{DiscoveryInfo, LaunchOptions};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime};
use tokio::process::{Child, Command};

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
    #[error("could not connect to the emulator: {0}")]
    Connect(String),
    #[error("emulator gRPC call failed: {0}")]
    Grpc(String),
    #[error("emulator console error: {0}")]
    Console(String),
    #[error("emulator console I/O failed: {0}")]
    ConsoleIo(std::io::Error),
    #[error("the emulator console token file {0} is missing or unreadable")]
    ConsoleTokenMissing(PathBuf),
    #[error("timed out waiting for the emulator")]
    Deadline,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The emulator has no clipboard service (gRPC Unimplemented/NotFound).
    #[error("this emulator has no clipboard service")]
    ClipboardUnsupported,
    /// The clipboard text is over the size the client accepts.
    #[error("the clipboard text is too large")]
    ClipboardTooLarge,
}

/// A running emulator launcher process. Its stdout and stderr go straight into
/// a per-launch log file (no pipes, so a detached emulator survives this app
/// quitting). Must be spawned inside a tokio runtime.
pub struct EmulatorProcess {
    child: Child,
    pid: u32,
    avd_id: String,
    avd_home: PathBuf,
    console_port: u16,
    grpc_port: u16,
    spawned_at: SystemTime,
    log: PathBuf,
    /// Set once `kill` has confirmed that no process of the group is left, so
    /// the group id is never signalled again after it could have been reused.
    #[cfg(unix)]
    group_gone: bool,
    #[cfg(windows)]
    job: Option<job::Job>,
}

/// Windows: a job object that kills everything the launcher spawned.
#[cfg(windows)]
mod job {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };

    pub struct Job(HANDLE);

    // SAFETY: a job handle can be used and closed from any thread.
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    impl Job {
        /// A job that terminates all its processes when the handle closes,
        /// with `process` assigned to it.
        pub fn with_process(process: HANDLE) -> Option<Job> {
            // SAFETY: plain Win32 calls on handles we own; `info` outlives the call.
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h.is_null() {
                    return None;
                }
                let job = Job(h);
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    std::ptr::from_ref(&info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 || AssignProcessToJobObject(h, process) == 0 {
                    return None;
                }
                Some(job)
            }
        }

        /// Lets the processes outlive the handle: clears kill-on-close, then
        /// closes the handle. If that fails the handle is kept open instead
        /// (closing it would kill the emulator now); the OS closes it, and
        /// stops the emulator, when this app exits.
        pub fn release(self) {
            // SAFETY: the handle is valid until drop; `info` outlives the call.
            let ok = unsafe {
                let info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                SetInformationJobObject(
                    self.0,
                    JobObjectExtendedLimitInformation,
                    std::ptr::from_ref(&info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                tracing::warn!(
                    "could not release the emulator's job object; it stops when the app exits"
                );
                std::mem::forget(self);
            }
        }

        pub fn terminate(&self) {
            // SAFETY: the handle is valid until drop.
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: closing the handle we created; this also kills the job.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

impl EmulatorProcess {
    /// Starts `emulator_bin` with `opts` and `env` added to the environment.
    /// `avd_home` is the folder the emulator's AVD must live in for
    /// `wait_ready` to accept its discovery file. Output goes to a new file
    /// `<log_dir>/emulator-<avd id>-<time>.log` (the 10 newest per device are kept).
    pub fn spawn(
        emulator_bin: &Path,
        opts: &LaunchOptions,
        env: &[(OsString, OsString)],
        avd_home: &Path,
        log_dir: &Path,
    ) -> Result<EmulatorProcess, EmuError> {
        let (log, out) = crate::log::create(log_dir, &opts.avd_id).map_err(EmuError::Spawn)?;
        let err = out.try_clone().map_err(EmuError::Spawn)?;
        let mut cmd = Command::new(emulator_bin);
        cmd.args(opts.args())
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .kill_on_drop(true);
        aemu_platform::process::hide_console(&mut cmd);
        // Own process group so `kill` reaches the qemu children as well.
        #[cfg(unix)]
        cmd.process_group(0);
        let spawned_at = SystemTime::now();
        let child = cmd.spawn().map_err(EmuError::Spawn)?;
        let pid = child.id().ok_or_else(|| {
            EmuError::Spawn(std::io::Error::other("the emulator exited immediately"))
        })?;
        #[cfg(windows)]
        let job = child
            .raw_handle()
            .and_then(|h| job::Job::with_process(h as _));
        #[cfg(windows)]
        if job.is_none() {
            tracing::warn!(pid, "could not put the emulator in a job object");
        }
        Ok(EmulatorProcess {
            child,
            pid,
            avd_id: opts.avd_id.clone(),
            avd_home: avd_home.to_path_buf(),
            console_port: opts.console_port,
            grpc_port: opts.grpc_port,
            spawned_at,
            log,
            #[cfg(unix)]
            group_gone: false,
            #[cfg(windows)]
            job,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    /// The last output lines (at most 50), oldest first, from the log file.
    pub fn output_tail(&self) -> String {
        crate::log::tail(&self.log)
    }

    /// The log file of this launch.
    pub fn log_path(&self) -> &Path {
        &self.log
    }

    /// Waits for the emulator to publish its discovery file. The launcher may
    /// start qemu under a different pid, so the file is matched on the AVD id,
    /// an AVD folder inside our AVD home, our console and gRPC ports and a
    /// modification time after the spawn; the returned info carries the pid of
    /// the process that wrote it.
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
                return Err(EmuError::ExitedEarly {
                    code: status.code(),
                    stderr_tail: self.output_tail(),
                });
            }
            let found = scan_entries(discovery_dirs, &self.avd_home)
                .into_iter()
                .find(|e| {
                    e.info.avd_id.as_deref() == Some(self.avd_id.as_str())
                        && e.info.grpc_port == Some(self.grpc_port)
                        && e.info.console_port == Some(self.console_port)
                        && e.modified.is_some_and(|m| m >= not_before)
                });
            if let Some(e) = found {
                return Ok(e.info);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(EmuError::Timeout);
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    /// Stops the emulator and everything it started: SIGTERM to the whole
    /// process group (also when the launcher already exited, qemu may still
    /// run), SIGKILL after 5 seconds. Windows: terminate the job object.
    pub async fn kill(&mut self) {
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
            // The launcher is gone; give the rest of the group the same grace.
            let deadline = tokio::time::Instant::now() + TERM_GRACE;
            while self.group_alive() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if self.group_alive() {
                self.signal_group(libc::SIGKILL);
            }
            self.group_gone = true;
        }
        #[cfg(windows)]
        {
            if let Some(job) = &self.job {
                job.terminate();
            }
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
        if self.group_gone {
            return;
        }
        if let Ok(pgid) = i32::try_from(self.pid) {
            // SAFETY: plain signal delivery to the process group we created;
            // ESRCH (nothing left) is fine.
            unsafe {
                libc::kill(-pgid, sig);
            }
        }
    }

    #[cfg(unix)]
    fn group_alive(&self) -> bool {
        match i32::try_from(self.pid) {
            // SAFETY: signal 0 only checks that the group exists.
            Ok(pgid) if !self.group_gone => unsafe { libc::kill(-pgid, 0) == 0 },
            _ => false,
        }
    }

    /// Leaves the emulator running after this handle is gone (quitting the app
    /// without stopping devices): nothing is signalled now or later. Its output
    /// keeps going to the log file.
    pub fn detach(mut self) {
        #[cfg(windows)]
        if let Some(job) = self.job.take() {
            job.release();
        }
        #[cfg(unix)]
        {
            self.group_gone = true;
        }
        // `kill_on_drop` would still kill the launcher, so the child's
        // destructor must never run.
        std::mem::forget(self);
    }

    /// The exit code if the process has exited (-1 when killed by a signal).
    pub fn has_exited(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            _ => None,
        }
    }
}

impl Drop for EmulatorProcess {
    fn drop(&mut self) {
        // kill_on_drop only reaches the launcher; take its children with it.
        // (Windows: dropping the job object does that.)
        #[cfg(unix)]
        self.signal_group(libc::SIGKILL);
    }
}
