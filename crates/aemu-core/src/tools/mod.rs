//! Developer tools on a running device: install apps, control apps, and (in
//! later tasks) files, processes, logcat and a shell. The UI sends
//! `Command::Tool { id, cmd }` and gets `Event::Tool { id, update }` back;
//! every failure is a `ToolUpdate::Failed`, never an `Event::Error`, so the
//! tool's window can show it where it happened.

mod apps;

use crate::state::{SharedCore, not_running, uerr};
use crate::{Event, devices};
use aemu_adb::{Adb, serial_for_console_port};
use aemu_avd::DeviceKind;
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::path::PathBuf;

pub use aemu_adb::{
    DirListing, FileEntry, FileKind, LogLevel, LogLine, PackageInfo, ProcessInfo,
    format_threadtime, valid_package_name,
};

/// Shown where a root action is disabled on a Play Store device.
pub const NO_ROOT: &str = "Play Store devices can't run as root. Use a Research device.";

#[derive(Debug, Clone)]
pub enum AppAction {
    Launch,
    Stop,
    Restart,
}

/// A request for a tool on one device. Paths on the device are absolute.
#[derive(Debug, Clone)]
pub enum ToolCommand {
    InstallApk(PathBuf),
    ListApps {
        include_system: bool,
    },
    App {
        package: String,
        action: AppAction,
    },
    ExportApk(String),
    ExportAppData(String),
    ListFiles(String),
    Pull(String),
    Push {
        local: Vec<PathBuf>,
        remote_dir: String,
    },
    ListProcesses,
    KillProcess(u32),
    StartLogcat,
    StopLogcat,
    OpenShell,
    ShellLine(String),
    CloseShell,
    SaveLog(String),
    CloseAll,
}

#[derive(Debug, Clone)]
pub enum ToolUpdate {
    Installed { file_name: String },
    Apps(Vec<PackageInfo>),
    Files { path: String, listing: DirListing },
    Processes(Vec<ProcessInfo>),
    Logcat(Vec<LogLine>),
    LogcatEnded,
    Shell(Vec<String>),
    ShellEnded,
    Saved { what: String, path: PathBuf },
    Done(String),
    Failed(UserError),
}

/// A running device as the tools reach it.
pub(crate) struct Target {
    pub adb: Adb,
    pub serial: String,
    /// Used by the file and export tools of later tasks.
    #[allow(dead_code)]
    pub kind: DeviceKind,
    /// adbd runs as root (Research devices only).
    #[allow(dead_code)]
    pub root: bool,
}

/// The device must be running; a Research device gets adb root once.
pub(crate) async fn target(core: &SharedCore, id: &str) -> Result<Target, UserError> {
    let port = core
        .live()
        .get(id)
        .filter(|l| l.state == RunState::Running)
        .and_then(|l| l.console_port)
        .ok_or_else(|| not_running(id))?;
    let kind = devices::find_avd(core, id)?.meta.kind;
    let adb = core.ensure_adb_quiet().await.ok_or_else(|| {
        uerr(
            "adb isn't available",
            "Install Android SDK Platform-Tools from Components.",
            "",
        )
    })?;
    let serial = serial_for_console_port(port);
    let root = match kind {
        DeviceKind::PlayStore => false,
        DeviceKind::Research => ensure_rooted(core, &adb, id, &serial).await?,
    };
    Ok(Target {
        adb,
        serial,
        kind,
        root,
    })
}

/// Restarts adbd as root once per run of the device. Concurrent tool
/// commands wait on the lock, so `adb root` is never issued twice at once.
async fn ensure_rooted(
    core: &SharedCore,
    adb: &Adb,
    id: &str,
    serial: &str,
) -> Result<bool, UserError> {
    let is_rooted = || core.live().get(id).is_some_and(|l| l.rooted);
    if is_rooted() {
        return Ok(true);
    }
    let _guard = core.root_lock.lock().await;
    if is_rooted() {
        return Ok(true);
    }
    let failed = |details: String| {
        uerr(
            format!("Couldn't get root on {}", core.name_of(id)),
            "Restart the device and try again.",
            details,
        )
    };
    match adb.ensure_root(serial).await {
        Ok(true) => {
            if let Some(l) = core.live().get_mut(id) {
                l.rooted = true;
            }
            Ok(true)
        }
        Ok(false) => Err(failed("adbd cannot run as root on this build".into())),
        Err(e) => Err(failed(e.to_string())),
    }
}

/// Runs a tool command in the background and answers with `Event::Tool`.
pub(crate) fn handle(core: &SharedCore, id: String, cmd: ToolCommand) {
    let core = core.clone();
    tokio::spawn(async move {
        let update = match run(&core, &id, cmd).await {
            Ok(u) => u,
            Err(e) => ToolUpdate::Failed(e),
        };
        core.emit(Event::Tool { id, update });
    });
}

async fn run(core: &SharedCore, id: &str, cmd: ToolCommand) -> Result<ToolUpdate, UserError> {
    match cmd {
        ToolCommand::InstallApk(path) => apps::install(core, id, &path).await,
        ToolCommand::ListApps { include_system } => apps::list(core, id, include_system).await,
        ToolCommand::App { package, action } => apps::control(core, id, &package, action).await,
        _ => Err(uerr(
            "Not available yet",
            "This tool isn't part of this version.",
            "",
        )),
    }
}
