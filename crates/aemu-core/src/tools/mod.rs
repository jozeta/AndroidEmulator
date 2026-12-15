//! Developer tools on a running device: install apps, control apps, and (in
//! later tasks) files, processes, logcat and a shell. The UI sends
//! `Command::Tool { id, cmd }` and gets `Event::Tool { id, update }` back;
//! every failure is a `ToolUpdate::Failed`, never an `Event::Error`, so the
//! tool's window can show it where it happened.

mod apps;
mod files;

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
    pub kind: DeviceKind,
    /// adbd runs as root (Research devices only).
    pub root: bool,
}

impl Target {
    /// For tools that only work as root: a Play Store device (or any device
    /// without root) is refused here and root is never attempted.
    pub(crate) fn require_root(&self) -> Result<(), UserError> {
        if self.root {
            Ok(())
        } else {
            Err(uerr("This needs root", NO_ROOT, ""))
        }
    }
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
        let updates = match run(&core, &id, cmd).await {
            Ok(u) => u,
            Err(e) => vec![ToolUpdate::Failed(e)],
        };
        for update in updates {
            core.emit(Event::Tool {
                id: id.clone(),
                update,
            });
        }
    });
}

/// The updates a command answers with, in order (most answer with one).
async fn run(core: &SharedCore, id: &str, cmd: ToolCommand) -> Result<Vec<ToolUpdate>, UserError> {
    let one = |u: Result<ToolUpdate, UserError>| u.map(|u| vec![u]);
    match cmd {
        ToolCommand::InstallApk(path) => one(apps::install(core, id, &path).await),
        ToolCommand::ListApps { include_system } => one(apps::list(core, id, include_system).await),
        ToolCommand::App { package, action } => {
            one(apps::control(core, id, &package, action).await)
        }
        ToolCommand::ExportApk(pkg) => one(apps::export_apk(core, id, &pkg).await),
        ToolCommand::ExportAppData(pkg) => one(apps::export_app_data(core, id, &pkg).await),
        ToolCommand::ListFiles(path) => files::list(core, id, &path).await,
        ToolCommand::Pull(remote) => files::pull(core, id, &remote).await,
        ToolCommand::Push { local, remote_dir } => files::push(core, id, &local, &remote_dir).await,
        _ => Err(uerr(
            "Not available yet",
            "This tool isn't part of this version.",
            "",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target_of(kind: DeviceKind, root: bool) -> Target {
        Target {
            adb: Adb::new(PathBuf::from("adb"), 5137, vec![]),
            serial: "emulator-5554".into(),
            kind,
            root,
        }
    }

    #[test]
    fn root_only_tools_are_refused_without_root() {
        let e = target_of(DeviceKind::PlayStore, false)
            .require_root()
            .expect_err("no root on Play Store");
        assert_eq!(e.next_step, NO_ROOT);
        assert!(target_of(DeviceKind::Research, true).require_root().is_ok());
    }
}
