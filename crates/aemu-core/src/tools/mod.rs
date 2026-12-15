//! Developer tools on a running device: install apps, control apps, and (in
//! later tasks) files, processes, logcat and a shell. The UI sends
//! `Command::Tool { id, cmd }` and gets `Event::Tool { id, update }` back;
//! every failure is a `ToolUpdate::Failed` (`AppsFailed` for `ListApps`, `LogcatFailed` for
//! `StartLogcat`, `ProcessesFailed` for `ListProcesses`, `ShellFailed` for `OpenShell`, `FilesFailed` for `ListFiles`),
//! never an `Event::Error`, so the tool's window can show it where it
//! happened.

mod apps;
mod files;
mod flow;
pub(crate) use files::{STALE_PULL_AGE, sweep_stale_pulls};
pub use flow::Credit;
mod logcat;
mod processes;
mod shell;
mod untar;

use crate::state::{SharedCore, next_epoch, not_running, uerr};
use crate::{Event, devices};
use aemu_adb::{Adb, serial_for_console_port};
use aemu_avd::DeviceKind;
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::Instant;

/// Logcat lines are sent to the UI in batches of at most this many...
pub(crate) const LOG_BATCH_MAX: usize = 500;
/// ...or whatever arrived within this time of the first pending line.
pub(crate) const LOG_BATCH_WAIT: Duration = Duration::from_millis(100);
/// The same limits for shell output.
pub(crate) const SHELL_BATCH_MAX: usize = 200;
pub(crate) const SHELL_BATCH_WAIT: Duration = Duration::from_millis(50);

/// Collects streamed items so the UI gets a few bounded updates instead of
/// one per line.
pub(crate) struct Batch<T> {
    items: Vec<T>,
    since: Option<Instant>,
    max: usize,
    wait: Duration,
}

impl<T> Batch<T> {
    pub(crate) fn new(max: usize, wait: Duration) -> Self {
        Self {
            items: Vec::new(),
            since: None,
            max,
            wait,
        }
    }

    /// Adds `item`; returns the batch if it is now full.
    pub(crate) fn push(&mut self, item: T) -> Option<Vec<T>> {
        self.since.get_or_insert_with(Instant::now);
        self.items.push(item);
        (self.items.len() >= self.max).then(|| self.take())
    }

    /// When the pending items are due, if there are any.
    pub(crate) fn due(&self) -> Option<Instant> {
        self.since.map(|s| s + self.wait)
    }

    /// Everything pending (possibly nothing).
    pub(crate) fn take(&mut self) -> Vec<T> {
        self.since = None;
        std::mem::take(&mut self.items)
    }
}

pub use aemu_adb::{
    DirListing, FileEntry, FileKind, LogLevel, LogLine, MAX_ITEMS, PackageInfo, ProcessInfo,
    format_threadtime, valid_package_name,
};
pub use logcat::{MAX_SAVED_LOG_BYTES, log_too_big};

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
    /// Pull a folder: it comes as a tar stream that is extracted by our own
    /// code, which refuses unsafe names and skips links.
    PullFolder(String),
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
    Installed {
        file_name: String,
    },
    Apps(Vec<PackageInfo>),
    Files {
        path: String,
        listing: DirListing,
    },
    Processes(Vec<ProcessInfo>),
    Logcat(Vec<LogLine>),
    LogcatEnded,
    Shell(Vec<String>),
    /// The shell session is open; `root` says whether it really runs as
    /// root (`id -u` was checked once).
    ShellOpened {
        root: bool,
    },
    ShellEnded,
    Saved {
        what: String,
        path: PathBuf,
    },
    Done(String),
    /// A command failed, or the device had an error of its own (Rotate,
    /// input, its screen): shown as the device window's notice.
    Failed(UserError),
    /// `ListApps` failed (a plain `Failed` could answer any command; the
    /// Apps tab must know its list won't come).
    AppsFailed(UserError),
    /// `StartLogcat` failed: no stream is running, and no `LogcatEnded`
    /// will follow.
    LogcatFailed(UserError),
    /// `ListProcesses` failed: the Processes tab stops waiting for a list.
    ProcessesFailed(UserError),
    /// `OpenShell` failed: no session runs, and no `ShellEnded` will follow.
    ShellFailed(UserError),
    /// `ListFiles` of `path` failed: the Files tab stops waiting for it.
    FilesFailed {
        path: String,
        error: UserError,
    },
}

/// A running device as the tools reach it.
pub(crate) struct Target {
    pub adb: Adb,
    pub serial: String,
    pub kind: DeviceKind,
    /// adbd runs as root (Research devices only).
    pub root: bool,
    /// The adbd generation the target was taken in (see `Live`).
    pub generation: u64,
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
    let (port, generation) = core
        .live()
        .get(id)
        .filter(|l| l.state == RunState::Running)
        .and_then(|l| Some((l.console_port?, l.generation)))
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
        DeviceKind::Research => ensure_rooted(core, &adb, id, &serial, generation).await?,
    };
    Ok(Target {
        adb,
        serial,
        kind,
        root,
        generation,
    })
}

/// A logcat or shell start whose target was taken before a snapshot load
/// restarted adbd: it would reach the new adbd (not root yet), so it is
/// refused instead.
pub(crate) fn device_reset() -> UserError {
    uerr(
        "The device was reset",
        "Open it again.",
        "A snapshot was loaded while it opened.",
    )
}

/// Restarts adbd as root once per adbd `generation` (a run of the device, or
/// the time since a snapshot load). Concurrent tool commands wait on the
/// lock, so `adb root` is never issued twice at once. Root is only recorded
/// if the generation is still current: an answer that arrives after the
/// device restarted doesn't count for the new run.
async fn ensure_rooted(
    core: &SharedCore,
    adb: &Adb,
    id: &str,
    serial: &str,
    generation: u64,
) -> Result<bool, UserError> {
    let is_rooted = || {
        core.live()
            .get(id)
            .is_some_and(|l| l.rooted && l.generation == generation)
    };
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
            if let Some(l) = core
                .live()
                .get_mut(id)
                .filter(|l| l.generation == generation)
            {
                l.rooted = true;
            }
            Ok(true)
        }
        Ok(false) => Err(failed("adbd cannot run as root on this build".into())),
        Err(e) => Err(failed(e.to_string())),
    }
}

/// A snapshot of device `id` was loaded: root is asked for again before the
/// next tool command, and a running logcat or shell (whose adb streams the
/// old adbd ended) is reported as ended.
pub(crate) fn adbd_restarted(core: &SharedCore, id: &str) {
    let ended = core
        .live()
        .get_mut(id)
        .map(crate::state::Live::adbd_restarted);
    let Some((logcat, shell)) = ended else {
        return;
    };
    if logcat {
        emit(core, id, ToolUpdate::LogcatEnded);
    }
    if shell {
        emit(core, id, ToolUpdate::ShellEnded);
    }
}

/// Sends one update for device `id` to the UI.
pub(crate) fn emit(core: &SharedCore, id: &str, update: ToolUpdate) {
    core.emit(Event::Tool {
        id: id.to_owned(),
        update,
        credit: Credit::default(),
    });
}

/// What a command takes from the moment it arrives. Commands arrive in order
/// but run as separate tasks, so anything that depends on that order is
/// settled here, synchronously.
#[derive(Default)]
struct Ticket {
    /// The logcat or shell epoch this start belongs to (see `Live`).
    epoch: u64,
    /// The input queue of a shell being opened.
    shell_input: Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
}

/// Runs a tool command in the background and answers with `Event::Tool`.
/// Stopping, closing and typing into the shell are done right here.
pub(crate) fn handle(core: &SharedCore, id: String, cmd: ToolCommand) {
    let mut ticket = Ticket::default();
    match &cmd {
        ToolCommand::StartLogcat => {
            if let Some(l) = core.live().get_mut(&id) {
                l.logcat_epoch = next_epoch();
                ticket.epoch = l.logcat_epoch;
            }
        }
        ToolCommand::OpenShell => {
            if let Some(l) = core.live().get_mut(&id) {
                l.shell_epoch = next_epoch();
                ticket.epoch = l.shell_epoch;
                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                l.shell_input = Some(tx);
                ticket.shell_input = Some(rx);
            }
        }
        ToolCommand::StopLogcat | ToolCommand::CloseShell | ToolCommand::CloseAll => {
            if let Some(l) = core.live().get_mut(&id) {
                match cmd {
                    ToolCommand::StopLogcat => l.stop_logcat(),
                    ToolCommand::CloseShell => l.stop_shell(),
                    _ => l.stop_tools(),
                }
            }
            return;
        }
        ToolCommand::ShellLine(line) => {
            if let Err(e) = shell::queue(core, &id, line) {
                emit(core, &id, ToolUpdate::Failed(e));
            }
            return;
        }
        _ => {}
    }
    let core = core.clone();
    let lists_apps = matches!(cmd, ToolCommand::ListApps { .. });
    let starts_logcat = matches!(cmd, ToolCommand::StartLogcat);
    let lists_processes = matches!(cmd, ToolCommand::ListProcesses);
    let opens_shell = matches!(cmd, ToolCommand::OpenShell);
    let listed_path = match &cmd {
        ToolCommand::ListFiles(path) => Some(path.clone()),
        _ => None,
    };
    tokio::spawn(async move {
        let updates = match run(&core, &id, cmd, ticket).await {
            Ok(u) => u,
            Err(e) if lists_apps => vec![ToolUpdate::AppsFailed(e)],
            Err(e) if starts_logcat => vec![ToolUpdate::LogcatFailed(e)],
            Err(e) if lists_processes => vec![ToolUpdate::ProcessesFailed(e)],
            Err(e) if opens_shell => vec![ToolUpdate::ShellFailed(e)],
            Err(e) => vec![match listed_path {
                Some(path) => ToolUpdate::FilesFailed { path, error: e },
                None => ToolUpdate::Failed(e),
            }],
        };
        for update in updates {
            emit(&core, &id, update);
        }
    });
}

/// The updates a command answers with, in order (most answer with one).
async fn run(
    core: &SharedCore,
    id: &str,
    cmd: ToolCommand,
    ticket: Ticket,
) -> Result<Vec<ToolUpdate>, UserError> {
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
        ToolCommand::PullFolder(remote) => files::pull_folder(core, id, &remote).await,
        ToolCommand::Push { local, remote_dir } => files::push(core, id, &local, &remote_dir).await,
        ToolCommand::ListProcesses => processes::list(core, id).await,
        ToolCommand::KillProcess(pid) => processes::kill(core, id, pid).await,
        ToolCommand::StartLogcat => logcat::start(core, id, ticket.epoch).await.map(|()| vec![]),
        ToolCommand::OpenShell => match ticket.shell_input {
            Some(rx) => shell::open(core, id, ticket.epoch, rx)
                .await
                .map(|()| vec![]),
            None => Err(not_running(id)),
        },
        ToolCommand::SaveLog(text) => one(logcat::save(core, id, text).await),
        // Done in `handle`.
        ToolCommand::ShellLine(_)
        | ToolCommand::StopLogcat
        | ToolCommand::CloseShell
        | ToolCommand::CloseAll => Ok(vec![]),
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
            generation: 0,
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
