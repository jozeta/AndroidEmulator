//! Orchestration between the UI and the lower crates: components, devices,
//! the per-device emulator supervisor, the private adb server and settings.
//!
//! The UI talks to the core only through [`Command`]s and [`Event`]s
//! ([`start`] returns the channels). Screen frames are not events: they go
//! into [`CoreHandle::frames`] and `Event::FrameReady(id)` says a new one is
//! there.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod commands;
mod components;
mod devices;
mod frames;
mod media;
mod settings;
mod state;
mod supervisor;

pub use aemu_avd::{
    AvdSpec, DeviceKind, DeviceProfile, FormFactor, SnapshotInfo, builtin_profiles,
};
pub use aemu_emulator::{Frame, KeyPress, RunState, map_view_to_device};
pub use aemu_platform::{AccelStatus, AppPaths};
pub use aemu_sdk::{
    Channel, ComponentEvent, ComponentSource, InstalledComponent, License, Phase, Revision,
    UserError,
};
pub use commands::Command;
pub use frames::FrameStore;
pub use settings::{DEFAULT_ADB_PORT, Settings};

use aemu_platform::Host;
use aemu_sdk::{ComponentManager, GoogleRepoSource};
use state::{Core, Emitter, Knobs, uerr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One device in the library list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSummary {
    pub id: String,
    pub display_name: String,
    pub kind: DeviceKind,
    pub form_factor: FormFactor,
    pub android_version: String,
    pub api_level: String,
    pub abi: String,
    pub resolution: (u32, u32),
    pub state: RunState,
    pub last_used: Option<String>,
    pub disk_bytes: u64,
    pub snapshots: Vec<SnapshotInfo>,
    /// A screen recording is in progress.
    pub recording: bool,
}

/// What the components screen and the new-device wizard show.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComponentsView {
    /// Licenses the user still has to accept for the base components and
    /// the offered system images.
    pub licenses_pending: Vec<License>,
    pub installed: Vec<InstalledComponent>,
    /// Base components (emulator, platform-tools) that are not installed.
    pub missing_base: Vec<String>,
    /// `(path, installed revision, newest stable revision)`.
    pub updates: Vec<(String, Revision, Revision)>,
    pub images: Vec<ImageChoice>,
}

/// A system image the wizard can offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageChoice {
    pub kind: DeviceKind,
    pub api_level: String,
    pub android_version: String,
    pub package_path: String,
    pub installed: bool,
    /// Download size in bytes.
    pub size: u64,
    pub channel: Channel,
    pub tablet_image: bool,
}

#[derive(Debug, Clone)]
pub enum Event {
    Components(ComponentsView),
    ComponentProgress(ComponentEvent),
    Devices(Vec<DeviceSummary>),
    /// A new frame for this device is in [`CoreHandle::frames`]. Sent at most
    /// once until the UI has read the frame.
    FrameReady(String),
    /// A screenshot or recording was saved.
    Saved {
        what: String,
        path: PathBuf,
    },
    /// Text for the clipboard.
    Clipboard(String),
    Error(UserError),
    Accel(AccelStatus),
    /// Quit is done; the UI may close.
    QuitReady,
}

/// Options for [`start_with`]. `Default` is what the app uses; tests point
/// the binaries, discovery folders and output folders at temporary ones.
pub struct CoreOptions {
    /// Don't connect over gRPC: a device counts as running as soon as its
    /// discovery file appears (tests with a fake emulator).
    pub skip_grpc: bool,
    /// Emulator binary (default `<sdk>/emulator/emulator`).
    pub emulator_bin: Option<PathBuf>,
    /// adb binary (default `<sdk>/platform-tools/adb`).
    pub adb_bin: Option<PathBuf>,
    /// Where emulators write discovery files (default: the real locations).
    pub discovery_dirs: Option<Vec<PathBuf>>,
    /// Time for a device to boot (default 180 s).
    pub boot_timeout: Duration,
    /// Time a device gets to shut down cleanly before it is killed (default 20 s).
    pub stop_grace: Duration,
    /// Folder that gets an `AndroidEmulator` subfolder for screenshots and
    /// recordings (default: the user's Pictures folder).
    pub pictures_dir: Option<PathBuf>,
    /// Folder holding `.emulator_console_auth_token` (default: home folder).
    pub console_token_home: Option<PathBuf>,
    /// Run `emulator -accel-check` at startup (default true).
    pub check_accel: bool,
    /// Component sources (default: Google's repository).
    pub sources: Option<Vec<Box<dyn ComponentSource>>>,
}

impl Default for CoreOptions {
    fn default() -> Self {
        CoreOptions {
            skip_grpc: false,
            emulator_bin: None,
            adb_bin: None,
            discovery_dirs: None,
            boot_timeout: Duration::from_secs(180),
            stop_grace: Duration::from_secs(20),
            pictures_dir: None,
            console_token_home: None,
            check_accel: true,
            sources: None,
        }
    }
}

/// The UI's end of the core.
pub struct CoreHandle {
    pub commands: std::sync::mpsc::Sender<Command>,
    pub events: std::sync::mpsc::Receiver<Event>,
    /// Latest screen frame per device.
    pub frames: FrameStore,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CoreHandle {
    /// Waits for the core thread to end (after `QuitReady`, or after the
    /// command sender is dropped).
    pub fn join(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Starts the core with default options. `repaint` is called after every
/// event so the UI wakes up.
pub fn start(paths: AppPaths, repaint: Box<dyn Fn() + Send + Sync>) -> CoreHandle {
    start_with(paths, repaint, CoreOptions::default())
}

/// Starts the core on its own thread with a multi-thread tokio runtime.
pub fn start_with(
    paths: AppPaths,
    repaint: Box<dyn Fn() + Send + Sync>,
    mut opts: CoreOptions,
) -> CoreHandle {
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<Command>();
    let (ev_tx, ev_rx) = std::sync::mpsc::channel::<Event>();
    let frames = FrameStore::default();
    let emitter = Emitter::new(ev_tx, repaint);
    let host = Host::current();
    let (settings, warning) = Settings::load(&paths.settings_file);
    let knobs = Knobs::from_options(&opts);
    let sources = opts
        .sources
        .take()
        .unwrap_or_else(GoogleRepoSource::default_sources);
    let manager =
        ComponentManager::new(paths.clone(), host, sources).with_channel_max(settings.channel);
    let core = Arc::new(Core {
        paths,
        host,
        knobs,
        settings,
        emitter,
        frames: frames.clone(),
        live: Mutex::default(),
        components: tokio::sync::RwLock::new(manager),
        installs: Mutex::default(),
        adb: tokio::sync::Mutex::new(None),
    });
    let thread = std::thread::Builder::new()
        .name("aemu-core".into())
        .spawn(move || run_thread(core, cmd_rx, warning))
        .ok();
    CoreHandle {
        commands: cmd_tx,
        events: ev_rx,
        frames,
        thread,
    }
}

fn run_thread(
    core: Arc<Core>,
    commands: std::sync::mpsc::Receiver<Command>,
    settings_warning: Option<String>,
) {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("aemu-core-rt")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            core.error(uerr(
                "The app couldn't start its background service",
                "Restart the app.",
                e.to_string(),
            ));
            return;
        }
    };
    rt.block_on(run(core, commands, settings_warning));
    // Don't hang on a stuck task at quit.
    rt.shutdown_timeout(Duration::from_secs(5));
}

async fn run(
    core: Arc<Core>,
    commands: std::sync::mpsc::Receiver<Command>,
    settings_warning: Option<String>,
) {
    if let Err(e) = core.paths.ensure_dirs() {
        core.error(uerr(
            "Couldn't create the app's data folder",
            "Check that your user folder is writable.",
            format!("{}: {e}", core.paths.root.display()),
        ));
    }
    if let Some(w) = settings_warning {
        core.error(uerr(
            "The settings file couldn't be read",
            "Default settings are used for now.",
            w,
        ));
    }
    supervisor::rediscover(&core).await;
    core.emit_devices();
    components::emit_view(&core).await;
    tokio::spawn(components::check_accel(core.clone()));

    // Forward the UI's blocking channel into the runtime. A plain thread, so
    // a UI that keeps its sender open never blocks runtime shutdown.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let forwarder = std::thread::Builder::new()
        .name("aemu-core-commands".into())
        .spawn(move || {
            while let Ok(cmd) = commands.recv() {
                if tx.send(cmd).is_err() {
                    break;
                }
            }
        });
    if let Err(e) = forwarder {
        core.error(uerr(
            "The app couldn't start its background service",
            "Restart the app.",
            e.to_string(),
        ));
        return;
    }

    loop {
        match rx.recv().await {
            Some(Command::Quit { stop_devices }) => {
                supervisor::quit(&core, stop_devices).await;
                core.emit(Event::QuitReady);
                return;
            }
            Some(cmd) => commands::handle(&core, cmd),
            // The UI is gone without a Quit: follow the setting.
            None => {
                supervisor::quit(&core, core.settings.stop_devices_on_quit).await;
                return;
            }
        }
    }
}
