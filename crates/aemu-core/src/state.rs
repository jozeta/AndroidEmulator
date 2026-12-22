//! State shared by the command loop and the tasks it spawns.

use crate::frames::FrameStore;
use crate::settings::Settings;
use crate::supervisor::{Ctl, Input};
use crate::{CoreOptions, Event};
use aemu_adb::Adb;
use aemu_emulator::{EmulatorClient, RunState, emulator_env};
use aemu_platform::{AppPaths, Host};
use aemu_sdk::{ComponentManager, UserError};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;

/// A user-facing error.
pub(crate) fn uerr(
    title: impl Into<String>,
    next_step: impl Into<String>,
    details: impl Into<String>,
) -> UserError {
    // Device output ends up in these texts (an adb error's stderr, a
    // reason): make it plain once, here.
    let plain = |s: String| aemu_adb::sanitize_line(&s, false);
    UserError {
        title: plain(title.into()),
        next_step: plain(next_step.into()),
        details: aemu_adb::sanitize_text(&details.into()),
    }
}

/// Starting, booting, running or stopping: an emulator process may exist.
pub(crate) fn is_active(state: &RunState) -> bool {
    matches!(
        state,
        RunState::Starting | RunState::Booting | RunState::Running | RunState::Stopping
    )
}

/// Sends events to the UI and wakes it up.
pub(crate) struct Emitter {
    tx: std::sync::mpsc::Sender<Event>,
    repaint: crate::Waker,
}

impl Emitter {
    pub(crate) fn new(tx: std::sync::mpsc::Sender<Event>, repaint: crate::Waker) -> Self {
        Emitter { tx, repaint }
    }

    pub(crate) fn emit(&self, event: Event) {
        let frame_of = match &event {
            Event::FrameReady(id) => Some(id.clone()),
            _ => None,
        };
        // A closed channel means the UI is gone; nothing to wake up then.
        if self.tx.send(event).is_ok() {
            (self.repaint)(frame_of.as_deref());
        }
    }
}

static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

/// A number never handed out before in this process. Logcat and shell epochs
/// and adbd generations all come from here, so a late answer from an earlier
/// run of a device (or an earlier adbd) can never match a later one.
pub(crate) fn next_epoch() -> u64 {
    NEXT_EPOCH.fetch_add(1, Ordering::Relaxed)
}

/// A screen recording in progress: the console writes to `file`, inside the
/// private staging folder `dir` (removed when this is dropped) or, for an
/// emulator that takes only bare file names, in the AVD's `console_out/`;
/// the file is moved into the Pictures folder as `name` when it stops.
pub(crate) struct Recording {
    /// Held only so the folder lives as long as the recording.
    pub _dir: tempfile::TempDir,
    pub file: PathBuf,
    /// The saved file's name without extension (`<id>-<time>`).
    pub name: String,
}

/// Runtime state of a device that has (or had) an emulator process.
/// Devices without an entry are stopped.
pub(crate) struct Live {
    pub state: RunState,
    pub display_name: String,
    /// Control channel of the device's supervisor task (None once it ended).
    pub ctl: Option<UnboundedSender<Ctl>>,
    pub client: Option<EmulatorClient>,
    pub input: Option<UnboundedSender<Input>>,
    pub console_port: Option<u16>,
    pub grpc_port: Option<u16>,
    /// The emulator process the device runs in (its discovery file's
    /// pid, the process that holds slirp's host sockets); set once it
    /// is found, cleared when the device is let go.
    pub emulator_pid: Option<u32>,
    pub stream: Option<AbortHandle>,
    pub recording: Option<Recording>,
    /// Polls whether the screen is on while the device runs.
    pub screen_poll: Option<AbortHandle>,
    /// The last reading of that poll.
    pub screen_on: Option<bool>,
    /// Asks the poll to look again soon (after a Power key).
    pub screen_nudge: Arc<tokio::sync::Notify>,
    /// adbd was restarted as root (Research devices, on first tool use).
    /// Only counts for [`Self::generation`].
    pub rooted: bool,
    /// The adbd this entry talks to: new for every run of the device and
    /// after a snapshot load (adbd comes back as it was saved). Root
    /// obtained for another generation is never recorded.
    pub generation: u64,
    /// The live logcat stream task (at most one per device).
    pub logcat: Option<AbortHandle>,
    /// The newest lines of that stream, for the AI connection (D20.9):
    /// emptied when it stops or another starts, dropped with this entry.
    pub log_ring: crate::tools::LogRing,
    /// The shell sessions, by [`crate::ShellId`] (each its own adb child).
    pub shells: [ShellSlot; crate::MAX_SHELLS],
    /// Renewed (from [`next_epoch`]) by every start and stop of logcat, in
    /// command order. A start that finds another number when it registers
    /// was overtaken by a stop: it ends its stream instead of keeping it.
    /// Each shell session has its own (`ShellSlot::epoch`).
    pub logcat_epoch: u64,
    /// The adb tab's command that is running (at most one per device).
    pub adb_cmd: Option<AdbCmdHandle>,
    /// The file transfers (pull, push, export) that run, by epoch.
    pub transfers: std::collections::HashMap<u64, TransferHandle>,
    /// The private database copies the device's windows have open; each
    /// one's folder is deleted when it is dropped from here.
    pub db_copies: Vec<crate::tools::DbCopy>,
    /// The raw capture file this run writes (started with capture).
    pub capture: Option<std::path::PathBuf>,
    /// This app started the run, so `capture` is known (an attached
    /// device may have been started with capture by an earlier run).
    pub capture_known: bool,
    /// The pcap recording in progress (started on the running device).
    pub pcap: Option<crate::capture_record::PcapRec>,
    /// The battery state this run's first battery change replaced (D1.8),
    /// what Reset battery restores; goes with the entry. The lock is held
    /// across a battery command's calls, so they go one at a time.
    pub battery_baseline: Arc<tokio::sync::Mutex<Option<aemu_emulator::BatteryState>>>,
}

/// A running transfer: the way to cancel it and the key of the action for
/// the UI.
pub(crate) struct TransferHandle {
    pub task: Option<AbortHandle>,
    pub key: String,
    /// Asked to stop; a transfer that cleans up after itself (a folder pull,
    /// a push) sees it and is not aborted.
    pub cancel: Arc<crate::tools::Cancel>,
    /// Whether the transfer stops by itself when cancelled (see `cancel`).
    pub graceful: bool,
    /// The UI's request id when this is an app analysis (a cancel answers
    /// it with `AppReportFailed`).
    pub analysis: Option<u64>,
}

/// A command of the adb tab that runs: the task that owns the adb child
/// (aborting the task ends the child) and a way to ask it to stop.
pub(crate) struct AdbCmdHandle {
    pub task: AbortHandle,
    /// Notified to stop the command and report that it was stopped.
    pub stop: Arc<tokio::sync::Notify>,
    /// Which command this is (see [`next_epoch`]).
    pub epoch: u64,
}

/// An open shell session: the task that owns the adb child (aborting the
/// task ends the child).
pub(crate) struct ShellHandle {
    pub task: AbortHandle,
}

/// One shell session of a device.
pub(crate) struct ShellSlot {
    /// The open session (none while closed or still opening).
    pub handle: Option<ShellHandle>,
    /// The task of the latest `OpenShell` (finished once the session is
    /// registered or refused). Quitting waits for it, so a session opened
    /// meanwhile hands its adb client to a reaper before the reapers are
    /// awaited.
    pub opening: Option<AbortHandle>,
    /// Input and resizes for the session. Created when `OpenShell` arrives
    /// (commands arrive in order), so lines typed right after it queue in
    /// order; gone when the session is closed, fails to open or ends.
    pub input: Option<UnboundedSender<crate::tools::ShellMsg>>,
    /// Renewed (from [`next_epoch`]) by every open and close of this
    /// session, in command order; an open that finds another number when it
    /// registers was overtaken and ends its stream instead of keeping it.
    pub epoch: u64,
}

impl ShellSlot {
    fn new() -> Self {
        ShellSlot {
            handle: None,
            opening: None,
            input: None,
            epoch: next_epoch(),
        }
    }

    /// Ends the session (and its adb process), also one still opening.
    fn stop(&mut self) {
        self.epoch = next_epoch();
        self.input = None;
        if let Some(s) = self.handle.take() {
            s.task.abort();
        }
    }
}

impl Live {
    pub(crate) fn new(state: RunState, display_name: String, ctl: UnboundedSender<Ctl>) -> Self {
        Live {
            state,
            display_name,
            ctl: Some(ctl),
            client: None,
            input: None,
            console_port: None,
            grpc_port: None,
            emulator_pid: None,
            stream: None,
            recording: None,
            screen_poll: None,
            screen_on: None,
            screen_nudge: Arc::default(),
            rooted: false,
            generation: next_epoch(),
            logcat: None,
            log_ring: crate::tools::LogRing::default(),
            shells: std::array::from_fn(|_| ShellSlot::new()),
            logcat_epoch: next_epoch(),
            adb_cmd: None,
            transfers: Default::default(),
            db_copies: Vec::new(),
            capture: None,
            capture_known: false,
            pcap: None,
            battery_baseline: Arc::default(),
        }
    }

    /// Takes the database copy whose file is `local` out of the list (the
    /// caller drops it, which deletes it); `None` for any other path.
    /// Whether a save holds the copy at `local` (it can't be closed now).
    pub(crate) fn db_copy_saving(&self, local: &std::path::Path) -> bool {
        self.db_copies
            .iter()
            .any(|c| c.file() == local && c.saving())
    }

    pub(crate) fn take_db_copy(&mut self, local: &std::path::Path) -> Option<crate::tools::DbCopy> {
        let i = self.db_copies.iter().position(|c| c.file() == local)?;
        Some(self.db_copies.remove(i))
    }

    /// Ends logcat (and its adb process), also one that is still starting.
    pub(crate) fn stop_logcat(&mut self) {
        self.logcat_epoch = next_epoch();
        self.log_ring.clear();
        if let Some(t) = self.logcat.take() {
            t.abort();
        }
    }

    /// The slot of shell session `session` (none past [`crate::MAX_SHELLS`]).
    pub(crate) fn shell(&self, session: crate::ShellId) -> Option<&ShellSlot> {
        self.shells.get(usize::from(session.0))
    }

    pub(crate) fn shell_mut(&mut self, session: crate::ShellId) -> Option<&mut ShellSlot> {
        self.shells.get_mut(usize::from(session.0))
    }

    /// Ends shell session `session` (and only its adb process), also one
    /// that is still opening.
    pub(crate) fn stop_shell(&mut self, session: crate::ShellId) {
        if let Some(slot) = self.shell_mut(session) {
            slot.stop();
        }
    }

    /// Ends every shell session.
    pub(crate) fn stop_shells(&mut self) {
        for slot in &mut self.shells {
            slot.stop();
        }
    }

    /// Ends the adb tab's command (and its adb process), also one that is
    /// still starting.
    pub(crate) fn stop_adb_cmd(&mut self) {
        if let Some(c) = self.adb_cmd.take() {
            c.task.abort();
        }
    }

    /// Ends logcat, the shell sessions and the adb tab's command.
    pub(crate) fn stop_tools(&mut self) {
        self.stop_logcat();
        self.stop_shells();
        self.stop_adb_cmd();
    }

    /// Stops every file transfer: each is told to stop, and those that don't
    /// stop by themselves are aborted.
    pub(crate) fn stop_transfers(&mut self) {
        for (_, t) in self.transfers.drain() {
            t.cancel.cancel();
            if let Some(task) = t.task
                && !t.graceful
            {
                task.abort();
            }
        }
    }

    /// A snapshot was loaded: adbd runs as it was saved (often not as root)
    /// and the streams of the old adbd are gone, so root is asked for again
    /// and a running logcat and shell sessions are ended. Returns whether
    /// logcat was running and the (session, epoch) of each open shell, so
    /// their ends can be reported. A start still on its way is refused when
    /// it registers (its target is of the old generation).
    pub(crate) fn adbd_restarted(&mut self) -> (bool, Vec<(crate::ShellId, u64)>) {
        self.rooted = false;
        self.generation = next_epoch();
        let logcat = self.logcat.is_some();
        let mut shells = Vec::new();
        for (n, slot) in (0u8..).zip(self.shells.iter_mut()) {
            if slot.handle.is_some() {
                shells.push((crate::ShellId(n), slot.epoch));
                slot.stop();
            }
        }
        if logcat {
            self.stop_logcat();
        }
        (logcat, shells)
    }

    /// Drops everything that talks to the emulator. Returns the database
    /// copies, which go with the device: the caller drops them (deleting
    /// their folders) after letting go of the live lock.
    #[must_use = "drop the copies after releasing the lock"]
    pub(crate) fn disconnect(&mut self) -> Vec<crate::tools::DbCopy> {
        self.stop_tools();
        let copies = std::mem::take(&mut self.db_copies);
        // Transfers that clean up after themselves (an extraction removing
        // its folder) are told to stop and left to finish; the rest abort.
        self.stop_transfers();
        self.ctl = None;
        self.client = None;
        self.input = None;
        self.console_port = None;
        self.grpc_port = None;
        self.emulator_pid = None;
        self.recording = None;
        self.screen_on = None;
        self.rooted = false;
        if let Some(s) = self.stream.take() {
            s.abort();
        }
        if let Some(s) = self.screen_poll.take() {
            s.abort();
        }
        copies
    }
}

/// Test and tuning knobs from [`CoreOptions`] (everything but the sources).
pub(crate) struct Knobs {
    pub skip_grpc: bool,
    pub emulator_bin: Option<PathBuf>,
    pub adb_bin: Option<PathBuf>,
    pub discovery_dirs: Option<Vec<PathBuf>>,
    pub boot_timeout: Duration,
    pub stop_grace: Duration,
    pub pictures_dir: Option<PathBuf>,
    pub console_token_home: Option<PathBuf>,
    pub check_accel: bool,
    pub pick_ports: Option<crate::PortPicker>,
    pub screen_poll_interval: Duration,
    pub exports_dir: Option<PathBuf>,
    pub verify_timeout: Duration,
    pub host_isolation: bool,
    pub frida_start_timeout: Duration,
}

impl Knobs {
    /// Takes the port picker out of `o`; copies the rest.
    pub(crate) fn from_options(o: &mut CoreOptions) -> Self {
        Knobs {
            skip_grpc: o.skip_grpc,
            emulator_bin: o.emulator_bin.clone(),
            adb_bin: o.adb_bin.clone(),
            discovery_dirs: o.discovery_dirs.clone(),
            boot_timeout: o.boot_timeout,
            stop_grace: o.stop_grace,
            pictures_dir: o.pictures_dir.clone(),
            console_token_home: o.console_token_home.clone(),
            check_accel: o.check_accel,
            pick_ports: o.pick_ports.take(),
            screen_poll_interval: o.screen_poll_interval,
            exports_dir: o.exports_dir.clone(),
            verify_timeout: o.verify_timeout,
            frida_start_timeout: o.frida_start_timeout,
            host_isolation: o.host_isolation,
        }
    }
}

pub(crate) struct Core {
    pub paths: AppPaths,
    pub host: Host,
    pub knobs: Knobs,
    /// Current settings; the adb port in them only counts after a restart
    /// (see `adb_port`).
    pub settings: Mutex<Settings>,
    /// Held across every settings change and its write to disk, so writes
    /// don't share the temporary file and the newest snapshot lands last.
    pub settings_write: tokio::sync::Mutex<()>,
    /// Held across every command-history read-modify-write (the files are
    /// rewritten whole through one temporary name).
    pub history_write: tokio::sync::Mutex<()>,
    /// Command-history operations in the order they arrived.
    pub history_queue:
        Mutex<std::collections::VecDeque<(String, crate::HistoryKind, crate::HistoryOp)>>,
    /// The adb port setting this run started with (0: automatic), to tell
    /// whether a changed setting needs a restart.
    pub adb_port_setting: u16,
    /// The port of the private adb server: a free one picked when the server
    /// starts (the setting's own if it is free), never one that answers.
    pub adb_port: AtomicU16,
    pub emitter: Emitter,
    pub frames: FrameStore,
    pub live: Mutex<HashMap<String, Live>>,
    pub components: tokio::sync::RwLock<ComponentManager>,
    pub installs: Mutex<HashMap<String, CancellationToken>>,
    /// The private adb server once in use (started by this app, stopped at quit).
    pub adb: tokio::sync::Mutex<Option<Adb>>,
    /// Requests for the device-list worker (see [`devices_worker`]).
    pub devices_tx: UnboundedSender<DevMsg>,
    /// Devices whose files are being copied or deleted.
    pub busy: Mutex<std::collections::HashSet<String>>,
    /// Serialises `adb root` so concurrent tool commands ask only once.
    pub root_lock: tokio::sync::Mutex<()>,
    /// Which devices' leftover edit staging folders were swept this run.
    pub(crate) edit_sweeps: crate::tools::EditSweeps,
    /// The edit copies of stopped devices, kept for their next run.
    pub(crate) kept_db_copies: crate::tools::KeptCopies,
    /// Where certificate identities keep their private keys.
    pub keys: Arc<dyn aemu_platform::KeyStore>,
    /// The certificate identities, opened on first use. Locked only on
    /// blocking threads (its calls may wait for a keystore prompt).
    pub certs: Mutex<Option<aemu_certs::CertStore>>,
    /// Certificate commands, handled one after the other in arrival order
    /// (see `certs::worker`).
    pub certs_tx: UnboundedSender<crate::CertCommand>,
    /// One certificate check or install at a time per device.
    pub cert_ops: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The Chrome graphics fix: one change at a time per device, and the
    /// notes already shown.
    pub chrome_fix: crate::chrome_fix::ChromeFixState,
    /// The devices' clocks, read once per device run.
    pub(crate) clocks: crate::timeline::ClockCache,
    /// The app reports made so far (see `apkscan`).
    pub(crate) apk_cache: Mutex<crate::apkscan::ApkCache>,
    /// App analyses running, orphaned ones included (see `apkscan::RunSlot`).
    pub(crate) apk_running: crate::apkscan::RunSlots,
    /// The traffic proxy: its engine, flow store and devices that use it.
    pub proxy: crate::proxy::Proxy,
    /// The cancel flag of the capture summary that runs (at most one).
    pub capture_job: Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>,
    /// Devices whose stopped recording is being moved into the captures
    /// folder now, counted (see `capture_record::CaptureMoves`).
    pub(crate) capture_moving: crate::capture_record::CaptureMoves,
    /// Frida per device: our servers (their tokens), verified binaries and
    /// runs.
    pub(crate) frida: crate::frida::Frida,
    /// The Frida trace runs' recorded calls (shared with the UI's handle).
    pub(crate) traces: Arc<crate::TraceStore>,
    /// The compiled highlight words in use, and the ticket of the change
    /// that made them (a change that compiled for longer than a newer one
    /// is dropped).
    pub(crate) highlights: Mutex<crate::highlights::Live>,
    /// Runs inside the highlight compile, on its worker (tests make it slow).
    #[cfg(test)]
    pub(crate) highlight_compile_hook: Mutex<Option<crate::highlights::CompileHook>>,
    /// The workspace folders (one change at a time per workspace).
    pub workspaces: crate::WorkspaceStore,
    /// Which workspace is open on which device (in memory only).
    pub(crate) open_workspaces: crate::workspace::OpenWorkspaces,
    /// The APK workbench sessions (see `workbench`).
    pub(crate) workbenches: crate::workbench::Workbenches,
    /// The route playing on each device (see `geo::play`).
    pub(crate) routes: crate::geo::play::Playbacks,
    /// The exported activity sweep running on each device.
    pub(crate) sweeps: crate::sweep_activities::Sweeps,
    /// Each device's Timeline markers, in memory only (see `netcond`).
    pub(crate) markers: crate::netcond::Markers,
    /// The AI connection's listener and activity, this run only (see
    /// `mcp`).
    pub(crate) mcp: crate::mcp::McpConn,
}

impl Core {
    pub(crate) fn settings(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn emit(&self, event: Event) {
        self.emitter.emit(event);
    }

    pub(crate) fn error(&self, e: UserError) {
        tracing::warn!(title = %e.title, details = %e.details, "user-facing error");
        self.emit(Event::Error(e));
    }

    /// An error that belongs to device `id` (its rotation, input or screen):
    /// sent as the device's `ToolUpdate::Failed`, so its window shows it as
    /// a notice, or the library as a banner while no window is open.
    pub(crate) fn device_error(&self, id: &str, e: UserError) {
        tracing::warn!(device = id, title = %e.title, details = %e.details, "device error");
        self.emit(Event::Tool {
            id: id.to_owned(),
            update: crate::ToolUpdate::Failed(e),
            credit: crate::Credit::default(),
        });
    }

    pub(crate) fn live(&self) -> MutexGuard<'_, HashMap<String, Live>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn installs(&self) -> MutexGuard<'_, HashMap<String, CancellationToken>> {
        self.installs.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn is_busy(&self, id: &str) -> bool {
        self.busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }

    /// Marks a device busy; `None` if it already is.
    pub(crate) fn mark_busy(self: &Arc<Self>, id: &str) -> Option<BusyGuard> {
        let mut set = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        set.insert(id.to_string()).then(|| BusyGuard {
            core: self.clone(),
            id: id.to_string(),
        })
    }

    pub(crate) fn state_of(&self, id: &str) -> RunState {
        self.live()
            .get(id)
            .map_or(RunState::Stopped, |l| l.state.clone())
    }

    /// Sets a device's state (if it has an entry) and tells the UI.
    pub(crate) fn set_state(&self, id: &str, state: RunState) {
        if let Some(l) = self.live().get_mut(id) {
            l.state = state;
        }
        self.emit_devices();
    }

    /// Sends the device list with the current states. The states are taken
    /// now (so every change is reported, in order); the disk part is read by
    /// the device-list worker on a blocking thread.
    pub(crate) fn emit_devices(&self) {
        let states = crate::devices::live_states(self);
        let _ = self.devices_tx.send(DevMsg::List(states));
    }

    /// Waits until every device list requested so far has been sent.
    pub(crate) async fn flush_devices(&self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.devices_tx.send(DevMsg::Flush(tx)).is_ok() {
            let _ = rx.await;
        }
    }

    /// The display name of a device for messages (falls back to the id).
    pub(crate) fn name_of(&self, id: &str) -> String {
        self.live()
            .get(id)
            .map_or_else(|| id.to_string(), |l| l.display_name.clone())
    }

    /// The gRPC client of a started device.
    pub(crate) fn client(&self, id: &str) -> Result<EmulatorClient, UserError> {
        let live = self.live();
        match live.get(id) {
            Some(l) if l.state == RunState::Running => l.client.clone().ok_or_else(|| {
                uerr(
                    format!("Can't control {}", l.display_name),
                    "Stop the device and start it again from this app.",
                    "no gRPC connection to this emulator",
                )
            }),
            _ => Err(not_running(id)),
        }
    }

    /// A console and gRPC port pair not in `in_use`.
    pub(crate) fn pick_ports(&self, in_use: &[u16]) -> Option<(u16, u16)> {
        match &self.knobs.pick_ports {
            Some(pick) => pick(in_use),
            None => aemu_emulator::pick_ports(in_use),
        }
    }

    pub(crate) fn emulator_bin(&self) -> PathBuf {
        self.knobs.emulator_bin.clone().unwrap_or_else(|| {
            self.paths
                .sdk
                .join("emulator")
                .join(self.host.exe("emulator"))
        })
    }

    pub(crate) fn adb_bin(&self) -> PathBuf {
        self.knobs.adb_bin.clone().unwrap_or_else(|| {
            self.paths
                .sdk
                .join("platform-tools")
                .join(self.host.exe("adb"))
        })
    }

    pub(crate) fn discovery_dirs(&self) -> Vec<PathBuf> {
        self.knobs
            .discovery_dirs
            .clone()
            .unwrap_or_else(|| aemu_emulator::discovery_dirs(&self.paths.user_home))
    }

    /// Folder holding `.emulator_console_auth_token` (the user's home).
    pub(crate) fn console_token_home(&self) -> Option<PathBuf> {
        self.knobs
            .console_token_home
            .clone()
            .or_else(|| directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf()))
    }

    /// The private adb server, started on first use. A failure is reported
    /// and retried on the next call.
    pub(crate) async fn ensure_adb(&self) -> Option<Adb> {
        self.start_adb(false).await
    }

    /// [`Self::ensure_adb`] for background work: a failure is only logged.
    /// Shares the start path, so a server started here is stopped at quit
    /// under the same rule.
    pub(crate) async fn ensure_adb_quiet(&self) -> Option<Adb> {
        self.start_adb(true).await
    }

    /// The port the private adb server uses (see `Core::adb_port`).
    pub(crate) fn adb_port(&self) -> u16 {
        self.adb_port.load(Ordering::Relaxed)
    }

    async fn start_adb(&self, quiet: bool) -> Option<Adb> {
        match self.try_start_adb().await {
            Ok(adb) => Some(adb),
            Err(details) => {
                if quiet {
                    tracing::debug!("could not start the adb server: {details}");
                } else {
                    self.error(uerr(
                        "Couldn't start the adb server",
                        "Install Android SDK Platform-Tools from Components. Devices still run, \
                         but developer tools are unavailable.",
                        details,
                    ));
                }
                None
            }
        }
    }

    /// Starts the private adb server (or returns the running one). The port
    /// is stored for the emulator's environment only once a server answers on
    /// it; a failed start leaves nothing behind that a launch could pick up.
    pub(crate) async fn try_start_adb(&self) -> Result<Adb, String> {
        let mut guard = self.adb.lock().await;
        if let Some(adb) = guard.as_ref() {
            return Ok(adb.clone());
        }
        let mut last = None;
        let mut preferred = self.adb_port();
        for _ in 0..ADB_START_TRIES {
            // A port that already answers belongs to someone else: their
            // server is never used, so pick another.
            let Some(port) = free_port(preferred) else {
                break;
            };
            let adb = Adb::new(self.adb_bin(), port, emulator_env(&self.paths, port));
            match adb.start_server().await {
                Ok(()) => {
                    self.adb_port.store(port, Ordering::Relaxed);
                    *guard = Some(adb.clone());
                    return Ok(adb);
                }
                Err(e) => last = Some(e.to_string()),
            }
            // Only a port someone took in between is worth another try.
            if std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_ok() {
                break;
            }
            preferred = 0;
        }
        Err(last.unwrap_or_else(|| "no free port on this computer".into()))
    }
}

/// How often the adb server is started on a new port before giving up.
const ADB_START_TRIES: usize = 3;

/// `preferred` if nothing listens on it (0 asks for none in particular), else
/// a free loopback port the system hands out.
fn free_port(preferred: u16) -> Option<u16> {
    let lo = std::net::Ipv4Addr::LOCALHOST;
    if preferred != 0 && std::net::TcpListener::bind((lo, preferred)).is_ok() {
        return Some(preferred);
    }
    let l = std::net::TcpListener::bind((lo, 0)).ok()?;
    l.local_addr().ok().map(|a| a.port())
}

/// Clears a device's busy mark when dropped.
pub(crate) struct BusyGuard {
    core: Arc<Core>,
    id: String,
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.core
            .busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

pub(crate) fn busy(name: &str) -> UserError {
    uerr(
        format!("{name} is busy"),
        "Its files are being copied or deleted. Try again in a moment.",
        "",
    )
}

pub(crate) fn not_running(id: &str) -> UserError {
    uerr(
        format!("{id} isn't running"),
        "Start the device and wait until it has booted, then try again.",
        "",
    )
}

pub(crate) type SharedCore = Arc<Core>;

pub(crate) enum DevMsg {
    List(crate::devices::LiveStates),
    Flush(tokio::sync::oneshot::Sender<()>),
}

/// Builds and sends device lists one after the other, off the async workers.
pub(crate) async fn devices_worker(
    core: SharedCore,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<DevMsg>,
) {
    while let Some(msg) = rx.recv().await {
        match msg {
            DevMsg::List(states) => {
                let home = core.paths.avd_home.clone();
                match tokio::task::spawn_blocking(move || crate::devices::summaries(&home, &states))
                    .await
                {
                    Ok(list) => core.emit(Event::Devices(list)),
                    Err(e) => tracing::warn!("could not list devices: {e}"),
                }
            }
            DevMsg::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_wakes_its_device_and_other_events_wake_the_ui() {
        let woken = Arc::new(Mutex::new(vec![]));
        let seen = woken.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let e = Emitter::new(
            tx,
            Box::new(move |id| seen.lock().unwrap().push(id.map(str::to_owned))),
        );
        e.emit(Event::FrameReady("d".into()));
        e.emit(Event::StreamEnded("d".into()));
        assert_eq!(*woken.lock().unwrap(), [Some("d".to_owned()), None]);
        // Nothing is woken once the UI is gone.
        drop(rx);
        e.emit(Event::FrameReady("d".into()));
        assert_eq!(woken.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn disconnect_cancels_transfers_gracefully() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut live = Live::new(RunState::Running, "Phone".into(), tx);
        let cancel = Arc::new(crate::tools::Cancel::default());
        let seen = cancel.clone();
        let task = tokio::spawn(async move {
            // A transfer that cleans up after itself (an untar removing its
            // residue folder) and reports that it did.
            seen.cancelled().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            "cleaned up"
        });
        live.transfers.insert(
            1,
            TransferHandle {
                task: Some(task.abort_handle()),
                key: "pull".into(),
                cancel: cancel.clone(),
                graceful: true,
                analysis: None,
            },
        );
        let copies = live.disconnect();
        drop(copies);
        assert!(cancel.is_cancelled());
        assert!(live.transfers.is_empty());
        assert_eq!(task.await.expect("not aborted"), "cleaned up");
    }

    #[tokio::test]
    async fn disconnect_still_aborts_a_transfer_that_does_not_stop_itself() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut live = Live::new(RunState::Running, "Phone".into(), tx);
        let task = tokio::spawn(std::future::pending::<()>());
        live.transfers.insert(
            1,
            TransferHandle {
                task: Some(task.abort_handle()),
                key: "pull".into(),
                cancel: Arc::new(crate::tools::Cancel::default()),
                graceful: false,
                analysis: None,
            },
        );
        drop(live.disconnect());
        assert!(task.await.expect_err("aborted").is_cancelled());
    }

    #[test]
    fn epochs_are_never_reused_by_a_later_run() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut first = Live::new(RunState::Running, "Phone".into(), tx.clone());
        first.stop_tools();
        first.stop_tools();
        // The device stopped; the next run gets a new entry.
        let next = Live::new(RunState::Starting, "Phone".into(), tx);
        assert!(next.logcat_epoch > first.logcat_epoch);
        let newest = first.shells.iter().map(|s| s.epoch).max().unwrap_or(0);
        assert!(next.shells.iter().all(|s| s.epoch > newest));
    }

    #[test]
    fn device_text_in_an_error_is_made_plain() {
        let e = uerr(
            "Couldn't open a\u{1b}b",
            "Try\u{202e} again.",
            "line one\u{1b}[2J\n\tline two\u{7}",
        );
        assert_eq!(e.title, "Couldn't open a\u{241b}b");
        assert_eq!(e.next_step, "Try again.");
        assert_eq!(e.details, "line one\u{241b}[2J\n\tline two\u{2407}");
    }
}
