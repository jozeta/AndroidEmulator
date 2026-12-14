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
    UserError {
        title: title.into(),
        next_step: next_step.into(),
        details: details.into(),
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
    repaint: Box<dyn Fn() + Send + Sync>,
}

impl Emitter {
    pub(crate) fn new(
        tx: std::sync::mpsc::Sender<Event>,
        repaint: Box<dyn Fn() + Send + Sync>,
    ) -> Self {
        Emitter { tx, repaint }
    }

    pub(crate) fn emit(&self, event: Event) {
        // A closed channel means the UI is gone; nothing to wake up then.
        if self.tx.send(event).is_ok() {
            (self.repaint)();
        }
    }
}

/// A screen recording in progress: the console writes to `staging`, which is
/// moved into the Pictures folder when the recording stops.
pub(crate) struct Recording {
    pub staging: PathBuf,
}

/// Runtime state of a device that has (or had) an emulator process.
/// Devices without an entry are stopped.
pub(crate) struct Live {
    pub state: RunState,
    pub display_name: String,
    /// Started by this app (we hold the process); false for devices found
    /// running at startup.
    pub spawned: bool,
    /// Control channel of the device's supervisor task (None once it ended).
    pub ctl: Option<UnboundedSender<Ctl>>,
    pub client: Option<EmulatorClient>,
    pub input: Option<UnboundedSender<Input>>,
    pub console_port: Option<u16>,
    pub stream: Option<AbortHandle>,
    pub recording: Option<Recording>,
}

impl Live {
    pub(crate) fn new(
        state: RunState,
        display_name: String,
        spawned: bool,
        ctl: UnboundedSender<Ctl>,
    ) -> Self {
        Live {
            state,
            display_name,
            spawned,
            ctl: Some(ctl),
            client: None,
            input: None,
            console_port: None,
            stream: None,
            recording: None,
        }
    }

    /// Drops everything that talks to the emulator.
    pub(crate) fn disconnect(&mut self) {
        self.ctl = None;
        self.client = None;
        self.input = None;
        self.console_port = None;
        self.recording = None;
        if let Some(s) = self.stream.take() {
            s.abort();
        }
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
}

impl Knobs {
    pub(crate) fn from_options(o: &CoreOptions) -> Self {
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
        }
    }
}

pub(crate) struct Core {
    pub paths: AppPaths,
    pub host: Host,
    pub knobs: Knobs,
    pub settings: Settings,
    pub emitter: Emitter,
    pub frames: FrameStore,
    pub live: Mutex<HashMap<String, Live>>,
    pub components: tokio::sync::RwLock<ComponentManager>,
    pub installs: Mutex<HashMap<String, CancellationToken>>,
    /// The private adb server, once started.
    pub adb: tokio::sync::Mutex<Option<Adb>>,
}

impl Core {
    pub(crate) fn emit(&self, event: Event) {
        self.emitter.emit(event);
    }

    pub(crate) fn error(&self, e: UserError) {
        tracing::warn!(title = %e.title, details = %e.details, "user-facing error");
        self.emit(Event::Error(e));
    }

    pub(crate) fn live(&self) -> MutexGuard<'_, HashMap<String, Live>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn installs(&self) -> MutexGuard<'_, HashMap<String, CancellationToken>> {
        self.installs.lock().unwrap_or_else(|e| e.into_inner())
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

    /// Sends the current device list.
    pub(crate) fn emit_devices(&self) {
        self.emit(Event::Devices(crate::devices::summaries(self)));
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
        let mut guard = self.adb.lock().await;
        if let Some(adb) = guard.as_ref() {
            return Some(adb.clone());
        }
        let port = self.settings.adb_port;
        let adb = Adb::new(self.adb_bin(), port, emulator_env(&self.paths, port));
        match adb.start_server().await {
            Ok(()) => {
                *guard = Some(adb.clone());
                Some(adb)
            }
            Err(e) => {
                self.error(uerr(
                    "Couldn't start the adb server",
                    "Install Android SDK Platform-Tools from Components. Devices still run, \
                     but developer tools are unavailable.",
                    e.to_string(),
                ));
                None
            }
        }
    }
}

pub(crate) fn not_running(id: &str) -> UserError {
    uerr(
        format!("{id} isn't running"),
        "Start the device and wait until it has booted, then try again.",
        "",
    )
}

pub(crate) type SharedCore = Arc<Core>;
