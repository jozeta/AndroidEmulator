//! Developer tools on a running device: install apps, control apps, and (in
//! later tasks) files, processes, logcat and a shell. The UI sends
//! `Command::Tool { id, cmd }` and gets `Event::Tool { id, update }` back;
//! every failure is a `ToolUpdate::Failed` (`AppsFailed` for `ListApps`, `LogcatFailed` for
//! `StartLogcat`, `ProcessesFailed` for `ListProcesses`, `ShellFailed` for `OpenShell`, `FilesFailed` for `ListFiles`),
//! never an `Event::Error`, so the tool's window can show it where it
//! happened.

mod access;
mod adbcmd;
mod adbline;
pub(crate) use adbline::split_line;
pub(crate) use clipboard::code_of as grpc_code;
mod apps;
pub(crate) use apps::install_error;
mod backup;
mod clipboard;
pub use backup::{BACKUP_CAP, BACKUP_KEY_PREFIX, NOT_INCLUDED, backup_key};
pub use clipboard::{
    ClipText, ClipboardState, MAX_SHOWN_BYTES as MAX_CLIPBOARD_SHOWN,
    NOT_CONFIRMED as CLIPBOARD_NOT_CONFIRMED, TOO_LARGE as CLIPBOARD_TOO_LARGE,
    UNAVAILABLE as CLIPBOARD_UNAVAILABLE,
};
mod dbcopy;
mod dbowner;
mod dbsave;
mod dbstage;
pub use dbcopy::{DB_COPY_CAP, copy_state_unknown};
pub(crate) use dbcopy::{
    DIR_PREFIX as DB_COPY_PREFIX, DbCopy, KeptCopies, STALE_DB_AGE, copies_dir,
};
pub use dbowner::{
    DbEditCopy, DbHashes, DbOwner, EDIT_NEEDS_ROOT, NO_OWNER, OwnerFacts, db_edit_block, db_owner,
};
pub use dbsave::{BACKUP_GONE, TOO_LARGE_TO_RESTORE, TOO_LARGE_TO_SAVE};
pub use dbsave::{
    CHECK_AGAIN, DbSaveOutcome, DbSaveRequest, MAYBE_WRITTEN_CHECKED, MAYBE_WRITTEN_UNCHECKED,
    RESTORE_FAILED, RESTORE_MAYBE_CHECKED, RESTORE_MAYBE_UNCHECKED, RESTORE_NOT_UNDONE,
    RESTORE_UNCERTAIN, RESTORE_UNDONE_CHECKED, RESTORE_UNDONE_UNCHECKED, RESTORE_UNSETTLED,
    RESTORED_CHECKED, RESTORED_UNCHECKED, SAVE_RUNNING, TEXT_BACKUP_ELSEWHERE, UNSETTLED,
    saved_text,
};
mod fileread;
mod props;
pub use access::{AccessKind, access_kind};
pub use fileread::{
    EDIT_CAP, FileFacts, FileType, HEX_PAGE, MAX_FACT_BYTES, MAX_PAGES_PER_READ, VIEW_CAP,
    file_type, is_database_file, is_db_companion,
};
pub use props::{FileProperties, FolderTotals, Hashes, MAX_TOTAL_ITEMS};
mod files;
mod flow;
pub use files::{MAX_PASTE_ITEMS, MAX_SAVED_TEXT_BYTES};
pub(crate) use files::{
    PULL_TEMP, RemoveOnDrop, STALE_PULL_AGE, create_private_dir, fresh_marker, make_private,
    new_private_dir, pull_error, pull_private_with, read_marked,
};
pub use flow::Credit;
mod logcat;
mod logring;
pub use logring::{LogRing, RING_BYTES, RING_LINES};
mod processes;
mod save;
pub use save::{
    CHANGED_ON_DEVICE, DATABASE_BACKUP_ELSEWHERE, DB_EDIT_ELSEWHERE, STAGING_PREFIX, SaveRequest,
    save_needs_root,
};
pub(crate) use save::{Sweeps as EditSweeps, on_device_up as save_on_device_up};
mod search;
mod searchcmd;
mod searchparse;
mod streamread;
pub use search::{LIKELY_RULE, MAX_FINDINGS, SecretFinding, parse_grep_hits};
mod shell;
pub(crate) use shell::ShellMsg;
pub use shell::{MAX_SHELLS, ShellId};
pub(crate) mod untar;

use crate::state::{Live, SharedCore, next_epoch, not_running, uerr};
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
/// The same limits for the adb tab's output lines.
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
    AppInfo, AppOp, AppOpMode, DevicePath, DirListing, FileEntry, FileKind, LogLevel, LogLine,
    MAX_ITEMS, MAX_RECENT_MINUTES, OpenPort, PackageInfo, PasteMode, PermKind, Permission,
    ProcessDetail, ProcessInfo, ProcessProperties, RecentEntry, RecentListing, SCRIPT_CAP,
    format_threadtime, protected_path, same_place, valid_app_op, valid_entry_name,
    valid_package_name, valid_permission,
};
pub(crate) use logcat::system_server_pid;
pub use logcat::{MAX_SAVED_LOG_BYTES, log_too_big};

/// Shown where a root action is disabled on a Play Store device.
pub const NO_ROOT: &str = "Play Store devices can't run as root. Use a Research device.";

/// What the app detail view shows about one app. The permissions and
/// app-ops are filled in by the permissions task; until then they are empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDetail {
    pub info: AppInfo,
    /// Whether `run-as` works for the app (the device's own answer); `None`
    /// when it could not be asked. The flag in `info` is display only.
    pub debuggable: Option<bool>,
    pub permissions: Vec<Permission>,
    pub ops: Vec<AppOp>,
    /// The device's report (`dumpsys package` or the app ops) was longer
    /// than its cap, so the card may miss some of it.
    pub cut: bool,
}

#[derive(Debug, Clone)]
pub enum AppAction {
    Launch,
    Stop,
    Restart,
}

/// A change to a file or folder of the device's file browser. Paths are
/// absolute; names are one plain name (see [`valid_entry_name`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOpRequest {
    /// Deletes a file, or a folder with everything in it.
    Delete(String),
    /// Renames `path` inside its own folder; never replaces an existing item.
    Rename { path: String, new_name: String },
    /// Creates the folder `name` inside `parent`.
    NewFolder { parent: String, name: String },
    /// Creates the empty file `name` inside `parent`; never replaces an
    /// existing item.
    NewFile { parent: String, name: String },
}

impl FileOpRequest {
    /// The folder whose listing the change affects.
    fn parent(&self) -> String {
        match self {
            FileOpRequest::Delete(path) | FileOpRequest::Rename { path, .. } => {
                files::parent_of(path)
            }
            FileOpRequest::NewFolder { parent, .. } | FileOpRequest::NewFile { parent, .. } => {
                parent.clone()
            }
        }
    }
}

/// The action key of the secret search (see `ToolCommand::action_key`).
pub const SEARCH_KEY: &str = "find-secrets";
/// The start of a database copy's action key (`open-db:<path>`).
const DB_COPY_KEY: &str = "open-db:";
/// The action key of a push (one at a time).
pub const PUSH_KEY: &str = "push";
/// The action key of Find recent.
pub const FIND_RECENT_KEY: &str = "find-recent";
/// The action key of saving the log.
pub const SAVE_LOG_KEY: &str = "save-log";
/// The action key of clearing the device's log.
pub const CLEAR_LOG_KEY: &str = "clear-log";

/// The action keys the UI marks busy, written once here (see
/// `ToolCommand::action_key`): the panels ask with the same helpers.
pub mod keys {
    use super::DB_COPY_KEY;

    /// An app action (start, stop, clear data, uninstall) on `package`.
    pub fn app(package: &str) -> String {
        format!("app:{package}")
    }
    /// A permission or app-op change of `package` (one at a time).
    pub fn app_setting(package: &str) -> String {
        format!("app-setting:{package}")
    }
    pub fn export_apk(package: &str) -> String {
        format!("export-apk:{package}")
    }
    pub fn export_data(package: &str) -> String {
        format!("export-data:{package}")
    }
    /// The analysis of a local APK file.
    pub fn analyze_file() -> String {
        "analyze-file".to_string()
    }
    /// The analysis of the app `package`.
    pub fn analyze(package: &str) -> String {
        format!("analyze:{package}")
    }
    /// The facts of `package`'s TLS rejections (`RejectionFacts`).
    pub fn rejection_facts(package: &str) -> String {
        format!("rejection-facts:{package}")
    }
    /// A download to a place the user picked (one at a time).
    pub fn download() -> String {
        "download".to_string()
    }
    /// A pull of the file or folder `path`.
    pub fn pull(path: &str) -> String {
        format!("pull:{path}")
    }
    pub fn kill(pid: u32) -> String {
        format!("kill:{pid}")
    }
    /// A delete, rename or new folder at `path`.
    /// A save or restore of the viewer's file `path` (one at a time).
    pub fn save(path: &str) -> String {
        format!("save:{path}")
    }
    pub fn file_op(path: &str) -> String {
        format!("file-op:{path}")
    }
    /// A paste into the folder `dest`.
    pub fn paste(dest: &str) -> String {
        format!("paste:{dest}")
    }
    /// The private copy of the database at `path`.
    pub fn db_copy(path: &str) -> String {
        format!("{DB_COPY_KEY}{path}")
    }
    /// Whether `key` is a database copy's.
    pub fn is_db_copy(key: &str) -> bool {
        key.starts_with(DB_COPY_KEY)
    }
    /// The edit copy of the database at `path` (`EditDatabase`).
    pub fn db_edit(path: &str) -> String {
        format!("{DB_EDIT_KEY}{path}")
    }
    /// Whether `key` is an edit copy's.
    pub fn is_db_edit(key: &str) -> bool {
        key.starts_with(DB_EDIT_KEY)
    }
    const DB_EDIT_KEY: &str = "edit-db:";
    /// Search in files `request` (`SearchFiles`): one key per request, so
    /// stopping one search (the viewer's, the panel's) leaves the others.
    pub fn search_files_for(request: u64) -> String {
        format!("{SEARCH_FILES_PREFIX}{request}")
    }
    /// The request of a Search in files key.
    pub fn search_request(key: &str) -> Option<u64> {
        key.strip_prefix(SEARCH_FILES_PREFIX)?.parse().ok()
    }
    const SEARCH_FILES_PREFIX: &str = "search-files:";
    /// A strings scan of a file (`FileStrings`).
    pub fn file_strings() -> String {
        "file-strings".to_string()
    }
    /// Whether `key` is a search's (the secret search, Search in files, a
    /// strings scan): stopped by `CancelAction` only, never answering once
    /// stopped.
    pub fn is_search(key: &str) -> bool {
        key == super::SEARCH_KEY || search_request(key).is_some() || key == "file-strings"
    }
    /// Whether `key` is a file transfer's (the transfer strip shows it).
    pub fn is_transfer(key: &str) -> bool {
        key.starts_with("pull:")
            || is_db_copy(key)
            || is_db_edit(key)
            || key.starts_with("export-")
            || key == super::PUSH_KEY
    }
}

/// Cancels the registered long commands whose action key `wanted` accepts,
/// says `note` once and ends each one's action.
fn cancel_registered(core: &SharedCore, id: &str, wanted: impl Fn(&str) -> bool, note: &str) {
    let cancelled: Vec<_> = core
        .live()
        .get_mut(id)
        .map(|l| {
            let epochs: Vec<u64> = l
                .transfers
                .iter()
                .filter(|(_, t)| wanted(&t.key))
                .map(|(e, _)| *e)
                .collect();
            epochs
                .into_iter()
                .filter_map(|e| l.transfers.remove(&e))
                .collect()
        })
        .unwrap_or_default();
    if !cancelled.is_empty() {
        emit(core, id, ToolUpdate::Done(note.into()));
    }
    for t in cancelled {
        t.cancel.cancel();
        if let Some(rid) = t.analysis {
            emit(
                core,
                id,
                ToolUpdate::AppReportFailed {
                    id: rid,
                    reason: uerr("The analysis was cancelled", "Start it again.", ""),
                },
            );
        }
        if let Some(task) = t.task
            && !t.graceful
        {
            task.abort();
        }
        // A stopped Search in files still ends its request, so its asker
        // never waits.
        if let Some(request) = keys::search_request(&t.key) {
            emit(core, id, request_end(request, false, SEARCH_STOPPED));
        }
        emit(core, id, ToolUpdate::ActionEnded(t.key));
    }
}

/// Why a Search in files ended early when its asker stopped it.
pub const SEARCH_STOPPED: &str = "Stopped";

/// The last answer of a search (`strings`: a strings list) `request` that
/// ended early for `reason`.
fn request_end(request: u64, strings: bool, reason: &'static str) -> ToolUpdate {
    if strings {
        ToolUpdate::FileStrings {
            request,
            runs: Vec::new().into(),
            done: true,
            more: false,
            stopped: Some(reason),
        }
    } else {
        ToolUpdate::FileSearch {
            request,
            matches: Vec::new().into(),
            done: Some(crate::SearchStats {
                stopped: Some(reason),
                ..crate::SearchStats::default()
            }),
        }
    }
}

/// The answers of a long command refused because device `id` left before
/// it was registered: the refusal, a search's end (`ends`) and the end of
/// its action `key`.
fn not_live_updates(
    id: &str,
    analysis: Option<u64>,
    ends: Option<(u64, bool)>,
    key: String,
) -> Vec<ToolUpdate> {
    let refusal = not_running(id);
    let mut out = vec![match analysis {
        Some(rid) => ToolUpdate::AppReportFailed {
            id: rid,
            reason: refusal,
        },
        None => ToolUpdate::Failed(refusal),
    }];
    if let Some((request, strings)) = ends {
        out.push(request_end(request, strings, REQUEST_REFUSED));
    }
    out.push(ToolUpdate::ActionEnded(key));
    out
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
    /// Backs up an app's data with the device's own backup (`bu backup
    /// -noapk <package>`, confirmed by the user on the device screen) and
    /// unpacks it with our own reader into a new private folder of the
    /// exports folder. Answers `BackupWaiting` once the device asks, then
    /// `Saved`. One backup runs at a time; `CancelAction(backup_key(..))`
    /// stops it (not `CancelTransfer`). Nothing is ever restored.
    BackupApp(String),
    /// The info card of an app (`dumpsys package`).
    AppDetail(String),
    /// Analyses an installed app: its APK files are pulled into a private
    /// temporary folder (removed afterwards) and read; answers `AppReport`.
    /// A report is cached by device, package and version code. It runs like
    /// a transfer: `CancelTransfer` stops it.
    /// The `u64` is the UI's request id: the answer (`AppReport`) or the
    /// refusal (`AppReportFailed`) carries it back.
    AnalyzeApp(String, u64),
    /// Analyses an APK file on this computer (no device is used); answers
    /// `AppReport` with no package.
    AnalyzeApkFile(PathBuf, u64),
    /// What the TLS rejections view judges `package`'s likely reason from:
    /// its report (from the cache or made now, like `AnalyzeApp`) read for
    /// each host the live traffic shows it rejecting on this device.
    /// Answers `RejectionFacts`, or `RejectionFactsFailed`.
    RejectionFacts {
        package: String,
    },
    /// Grants or revokes a runtime permission, then reads the card again.
    SetPermission {
        package: String,
        permission: String,
        grant: bool,
    },
    /// Sets an app-op's mode, then reads the card again.
    SetAppOp {
        package: String,
        op: String,
        mode: AppOpMode,
    },
    ListFiles(String),
    /// Deletes, renames or creates a file or folder, then answers
    /// `FileOpDone` (the Files tab reloads the folder).
    FileOp(FileOpRequest),
    /// Asks which of `items` (absolute paths) already exist in the folder
    /// `dest` and whether the paste is allowed at all, before the user
    /// confirms; answers `PastePlan`. Changes nothing.
    PastePlan {
        items: Vec<String>,
        dest: String,
        mode: PasteMode,
    },
    /// Copies or moves each of `items` into the folder `dest`, in order,
    /// stopping at the first that fails. `replace` is the exact list of
    /// names in `dest` the user confirmed for replacement (the `existing` of
    /// the `PastePlan` the confirm showed), compared ignoring case: only an
    /// item whose name is in it removes a same-named item in `dest` first;
    /// any other name found there stops the paste and nothing is removed.
    /// Answers `FileOpDone` for `dest` (and on a move for each folder the
    /// items left), then `Failed` naming the item that stopped it, if any.
    Paste {
        items: Vec<String>,
        dest: String,
        mode: PasteMode,
        replace: Vec<String>,
    },
    /// Asks where an item of the file browser really is (its folder resolved
    /// on the device); answers `ItemResolved`, or a failure when the place is
    /// outside the app and user storage.
    ResolveItem(String),
    /// Reads a file's facts and its first 4 MiB for the viewer; answers
    /// `FileContent`, or `FileReadFailed`.
    ReadFile {
        path: String,
    },
    /// Reads `count` pages (1 to `MAX_PAGES_PER_READ`, `HEX_PAGE` bytes
    /// each) of a file from page `first`, for the read-only paged viewer;
    /// answers `FilePages`, or `FileReadFailed`.
    ReadPages {
        path: String,
        first: u64,
        count: u32,
    },
    /// Reads an item's properties: facts, type from its first 4 KiB, and on
    /// request its hashes (files) and totals (folders); answers
    /// `FileProperties`, or `FilePropertiesFailed`. `request` is the
    /// caller's own number and comes back in the answer.
    FileProperties {
        request: u64,
        path: String,
        hashes: bool,
        totals: bool,
    },
    /// Lists the files under a folder changed in the last `minutes` (1 to
    /// 10 080); answers `Recent`.
    RecentFiles {
        dir: String,
        minutes: u32,
    },
    /// Searches the files under a folder for secrets (the shared rules of
    /// `SECRET_RULES`); answers `SecretFindings`. It runs like a transfer:
    /// `CancelTransfer` stops it.
    SearchSecrets {
        dir: String,
    },
    /// Searches a folder (with its subfolders) or one file for `spec`: the
    /// device streams it as `tar`, scanned on the host. Answers
    /// `FileSearch` batches, the last with `done`; `CancelAction` with
    /// `keys::search_files_for(request)` stops it, and it then answers once
    /// more: its end, stopped with [`SEARCH_STOPPED`]. `request` comes back
    /// in every answer.
    SearchFiles {
        spec: crate::FileSearchSpec,
        request: u64,
    },
    /// Lists the strings (ASCII and UTF-16 LE, at least `min_len`
    /// characters) of a file streamed from the device; answers
    /// `FileStrings` batches, the last with `done`. Stopped by
    /// `CancelAction` with `keys::file_strings()`.
    FileStrings {
        path: String,
        min_len: usize,
        request: u64,
    },
    Pull(String),
    /// Pull a folder: it comes as a tar stream that is extracted by our own
    /// code, which refuses unsafe names and skips links.
    PullFolder(String),
    /// Copies the items to the place the user picked on this computer: a
    /// plain existing folder, never a link. Nothing is overwritten (a taken
    /// name gets ` (2)`); answers one `Saved` per item that came and a
    /// `Failed` per item that didn't, then `Done("Downloaded N items to
    /// <folder>")`. A transfer (`keys::download()`): progress and
    /// `CancelTransfer`, which removes what was being written.
    Download {
        items: Vec<DownloadItem>,
        dest: DownloadDest,
    },
    Push {
        local: Vec<PathBuf>,
        remote_dir: String,
    },
    /// Reads the device clipboard (through the emulator, only when asked);
    /// answers `Clipboard`.
    ClipboardGet,
    /// Sets the device clipboard to this text (at most 4 KiB, set only on an
    /// explicit user action) and reads it back; answers `Clipboard`.
    ClipboardSet(ClipText),
    /// A device simulation command (F1); answered only by `Sim`.
    Sim(crate::sim::SimCommand),
    /// Starts or stops the exported activity sweep (F16); answered by
    /// `Sweep` rows and its `Done`, a refusal by `Failed`.
    Sweep(crate::SweepCommand),
    /// A network condition, Doze or App Standby command (F7); answered by
    /// `Net`, or `NetFailed` when it was refused or failed (both name it).
    Net(crate::netcond::NetCommand),
    /// Reads the package's App Links states (`pm get-app-links`, Android 12
    /// and later); answered by `AppLinks`.
    AppLinks(String),
    /// Asks the device to verify the package's domains again (it contacts
    /// each one), then reads the states; answered by `AppLinks`.
    ReverifyAppLinks(String),
    /// Dumps the screen's UI hierarchy and reads the window flags (F14),
    /// as the shell user; sends nothing to the screen. Answered by `Screen`.
    InspectScreen,
    ListProcesses,
    /// What one process has open (answered by `ProcessDetail`).
    ProcessDetail(u32),
    /// The properties of one process (answered by `ProcessProperties`).
    ProcessProperties(u32),
    KillProcess(u32),
    /// Starts the log stream. `buffers` are the log buffers to read (empty:
    /// main, system and crash).
    StartLogcat {
        buffers: Vec<aemu_adb::LogBufferKind>,
    },
    StopLogcat,
    /// Opens terminal session `session` at this size (rows, columns),
    /// replacing whatever that session ran. `request` is the caller's own
    /// number for this open; `ShellOpened` echoes it. At most
    /// [`MAX_SHELLS`] sessions run per device (each its own adb child).
    OpenShell {
        session: ShellId,
        rows: u16,
        cols: u16,
        request: u64,
    },
    /// Bytes typed into session `session` (at most 64 KiB per command).
    ShellInput {
        session: ShellId,
        bytes: crate::Content<Vec<u8>>,
    },
    /// The grid of session `session` changed size.
    ShellResize {
        session: ShellId,
        rows: u16,
        cols: u16,
    },
    /// Ends session `session` (and only its adb child).
    CloseShell {
        session: ShellId,
    },
    /// The Shell tab's command history file (see [`crate::HistoryOp`]),
    /// answered with `ShellHistory`; like `AdbHistory`, touched only when
    /// "Remember command history" is on.
    ShellHistory(crate::HistoryOp),
    /// Run one line of the adb tab as `adb -s <this device> ...`.
    AdbRun(String),
    /// Stop the adb tab's running command.
    AdbStop,
    /// The adb tab's command history file (see [`crate::HistoryOp`]); the
    /// core touches it only when "Remember command history" is on.
    AdbHistory(crate::HistoryOp),
    SaveLog(String),
    /// Saves `text` as a new private file in the exports folder, named
    /// `<device>-<stem>-<time>.<ext>`; `stem` and `ext` keep only `a-z`, `0-9`
    /// and `-`. At most [`MAX_SAVED_TEXT_BYTES`]; answers `Saved`.
    SaveText {
        stem: String,
        ext: String,
        text: String,
    },
    /// Copies a database file (and its `-wal`) of the device into a private
    /// folder of the app, at most [`DB_COPY_CAP`] bytes; answers
    /// `DatabaseCopy`. It runs like a transfer: `CancelTransfer` stops it.
    PullDatabase(String),
    /// Makes the edit copy of the database at `path`, with its app stopped
    /// (main file, `-wal`, `-journal` and a baseline copy); answers
    /// `DatabaseEditCopy` or `DatabaseEditFailed` with `request`. It runs
    /// like a transfer (`keys::db_edit`): `CancelTransfer` stops it.
    /// `CloseDatabase(work)` deletes the copy.
    EditDatabase {
        path: String,
        request: u64,
    },
    /// The database copied to this path was closed: its copy is deleted.
    /// Only a copy the core made for this device is ever touched. While a
    /// save of that copy runs it is kept and `DatabaseCloseRefused`
    /// answers ("Wait for the save to finish").
    CloseDatabase(PathBuf),
    /// Export database (decision 15): publishes the snapshot `local` (an
    /// `export-<n>.db` the worker wrote directly in one of this device's
    /// copy folders; anything else is refused) to `dest`, never over an
    /// existing file, and removes the snapshot; answers `Saved`.
    ExportDatabaseFile {
        local: PathBuf,
        dest: PathBuf,
    },
    CloseAll,
    /// Like `StartLogcat`, but only the lines from this log time on
    /// (`MM-DD HH:MM:SS.mmm`), to continue a log after a reconnect or a change
    /// of buffers.
    StartLogcatSince {
        since: String,
        buffers: Vec<aemu_adb::LogBufferKind>,
    },
    /// Empties the device's log buffers (`logcat -c`).
    ClearLogcat,
    /// Cancels the running pulls, pushes and exports (not a search).
    CancelTransfer,
    /// Stops the running command with this action key (see
    /// `ToolCommand::action_key`), for now the secret search (`find-secrets`).
    CancelAction(String),
    /// Writes the viewer's edited file back to the device through a
    /// verified staging copy, after a conflict check and (on the first
    /// write) a host backup; answers `FileSaved`, `SaveConflict` or
    /// `SaveFailed`.
    SaveFile(SaveRequest),
    /// Writes an edit copy's working file back over its device database,
    /// with its app stopped, after comparing the device's files with the
    /// copy's baseline and backing them up (spec call 10); a failed write
    /// restores that backup. Answers `DatabaseSaved`, `DatabaseConflict`
    /// or `DatabaseSaveFailed` (with `request`). One save or restore of a
    /// file at a time (`keys::save`).
    SaveDatabase(DbSaveRequest),
    /// The host backups of `path` on this device, newest first; answers
    /// `Backups`.
    ListBackups {
        path: String,
    },
    /// Writes backup `id` of `path` back to the device, after backing up
    /// what is there now; answers like `SaveFile` (with `request`).
    RestoreBackup {
        path: String,
        id: crate::BackupId,
        /// The files open in a viewer: their newest backup is never pruned
        /// (this one always counts as open).
        pinned: Vec<String>,
        request: u64,
    },
    /// Writes database backup `id` of `path` back to the device, in the
    /// save's order (stop the app, prove the owner, back up what is there
    /// now as one more record, stage and check every part, write the main
    /// file and write or remove `-wal` and `-journal` to match the record,
    /// remove `-shm`, check every file; a failed write puts back what was
    /// there). Answers like `SaveDatabase`: `DatabaseSaved` (`baseline` the
    /// restored parts' hashes, `backup` the record of what was there,
    /// `baseline_kept` false) or `DatabaseSaveFailed` (with `request`). A
    /// text backup is refused, and so is a restore while a save of that
    /// database runs. One save or restore of a file at a time
    /// (`keys::save`).
    RestoreDatabase {
        path: String,
        id: crate::BackupId,
        /// The files open in a viewer: their newest backup is never pruned
        /// (`path` always counts as open).
        pinned: Vec<String>,
        request: u64,
    },
    /// The bytes of backup `id` of `path` (for Compare); answers
    /// `BackupContent`, or `BackupReadFailed` (a database record too:
    /// "This is a database backup: restore it from the Database view.").
    ReadBackup {
        path: String,
        id: crate::BackupId,
    },
    /// Launches one of an app's exported components (the component
    /// launcher): the command is built from the app's report (cached, or
    /// made now) and the checked fields of `spec`, and runs as the shell
    /// user (through `su 2000` on a Research device). Answers
    /// `LaunchResult`, or `LaunchFailed` when it was refused or couldn't
    /// start; both carry `request`.
    Launch {
        spec: crate::LaunchSpec,
        request: u64,
    },
}

impl ToolCommand {
    /// What the UI calls this action while it runs (its button shows busy
    /// and the same action isn't started twice), or `None` for commands that
    /// have no such state. `ToolUpdate::ActionEnded` carries the same key.
    pub fn action_key(&self) -> Option<String> {
        Some(match self {
            ToolCommand::App { package, .. } => keys::app(package),
            ToolCommand::SetPermission { package, .. } | ToolCommand::SetAppOp { package, .. } => {
                keys::app_setting(package)
            }
            ToolCommand::ExportApk(p) => keys::export_apk(p),
            ToolCommand::ExportAppData(p) => keys::export_data(p),
            ToolCommand::BackupApp(p) => backup_key(p),
            ToolCommand::AnalyzeApp(p, _) => keys::analyze(p),
            ToolCommand::AnalyzeApkFile(..) => keys::analyze_file(),
            ToolCommand::RejectionFacts { package } => keys::rejection_facts(package),
            ToolCommand::Pull(path) | ToolCommand::PullFolder(path) => keys::pull(path),
            ToolCommand::Download { .. } => keys::download(),
            ToolCommand::Push { .. } => PUSH_KEY.to_string(),
            ToolCommand::RecentFiles { .. } => FIND_RECENT_KEY.to_string(),
            ToolCommand::SearchSecrets { .. } => SEARCH_KEY.to_string(),
            ToolCommand::SearchFiles { request, .. } => keys::search_files_for(*request),
            ToolCommand::FileStrings { .. } => keys::file_strings(),
            ToolCommand::KillProcess(pid) => keys::kill(*pid),
            ToolCommand::FileOp(op) => match op {
                FileOpRequest::Delete(path) | FileOpRequest::Rename { path, .. } => {
                    keys::file_op(path)
                }
                FileOpRequest::NewFolder { parent, name }
                | FileOpRequest::NewFile { parent, name } => {
                    keys::file_op(&format!("{}/{name}", parent.trim_end_matches('/')))
                }
            },
            ToolCommand::Paste { dest, .. } => keys::paste(dest),
            ToolCommand::InstallApk(_) => "install".to_string(),
            ToolCommand::SaveLog(_) => SAVE_LOG_KEY.to_string(),
            ToolCommand::SaveText { .. } => "save-text".to_string(),
            ToolCommand::PullDatabase(path) => keys::db_copy(path),
            ToolCommand::EditDatabase { path, .. } => keys::db_edit(path),
            ToolCommand::ClearLogcat => CLEAR_LOG_KEY.to_string(),
            ToolCommand::SaveFile(req) => keys::save(&req.path),
            ToolCommand::SaveDatabase(req) => keys::save(&req.path),
            ToolCommand::RestoreBackup { path, .. } | ToolCommand::RestoreDatabase { path, .. } => {
                keys::save(path)
            }
            _ => return None,
        })
    }

    /// Whether a cancelled transfer is left to stop by itself (it cleans up
    /// what it left behind) instead of being aborted.
    fn stops_itself(&self) -> bool {
        matches!(
            self,
            ToolCommand::PullFolder(_)
                | ToolCommand::Download { .. }
                | ToolCommand::Push { .. }
                | ToolCommand::BackupApp(_)
        )
    }

    /// Whether this command is registered in `Live::transfers` (a file
    /// transfer, the secret search or a backup) so that it can be cancelled:
    /// `CancelTransfer` stops the file transfers, `CancelAction` the search
    /// and the backup.
    fn is_transfer(&self) -> bool {
        matches!(
            self,
            ToolCommand::Pull(_)
                | ToolCommand::PullFolder(_)
                | ToolCommand::Download { .. }
                | ToolCommand::Push { .. }
                | ToolCommand::ExportApk(_)
                | ToolCommand::ExportAppData(_)
                | ToolCommand::AnalyzeApp(..)
                | ToolCommand::SearchSecrets { .. }
                | ToolCommand::SearchFiles { .. }
                | ToolCommand::FileStrings { .. }
                | ToolCommand::PullDatabase(_)
                | ToolCommand::EditDatabase { .. }
                | ToolCommand::BackupApp(_)
        )
    }
}

/// One thing to download: a device path and whether it is a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadItem {
    pub path: String,
    pub folder: bool,
}

/// Where a download goes on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadDest {
    /// One file, saved under this name in its folder.
    File(PathBuf),
    /// A plain existing folder; every item keeps its own name.
    Folder(PathBuf),
}

/// How a command of the adb tab ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdbExit {
    Code(i32),
    /// adb ended without an exit code (a signal).
    NoCode,
    /// The user stopped it.
    Stopped,
    /// It ran for longer than the limit and was stopped.
    TimedOut,
}

#[derive(Debug, Clone)]
pub enum ToolUpdate {
    Installed {
        file_name: String,
    },
    Apps(Vec<PackageInfo>),
    AppDetail(Box<AppDetail>),
    /// The answer of `AnalyzeApp` (`package` is the app) or `AnalyzeApkFile`
    /// (`package` is `None`).
    AppReport {
        /// The request id of the command.
        id: u64,
        package: Option<String>,
        report: std::sync::Arc<aemu_apk::AppReport>,
    },
    /// `AnalyzeApp` or `AnalyzeApkFile` request `id` failed, was refused
    /// (two analyses already running), timed out or was cancelled.
    AppReportFailed {
        id: u64,
        reason: UserError,
    },
    /// The answer of `RejectionFacts`: the app's targetSdk as Android
    /// applies its defaults (`exposure_target_sdk`), and per rejected host
    /// `(host, trusts_user, has_pins)`, read as `report_host_rules` reads
    /// them (an incomplete report: trusted, no pins). At most
    /// `MAX_GROUP_HOSTS` hosts; a host not listed was rejected afterwards
    /// (ask again).
    RejectionFacts {
        package: String,
        target_sdk: Option<u32>,
        rules: Vec<(String, bool, bool)>,
    },
    /// `RejectionFacts` of `package` failed (the app couldn't be analysed):
    /// the reason is then unknown.
    RejectionFactsFailed {
        package: String,
        error: UserError,
    },
    /// The backup of `package` started: the device shows its confirmation,
    /// which the user answers on the device screen.
    BackupWaiting {
        package: String,
    },
    Files {
        path: String,
        listing: DirListing,
    },
    /// A `FileOp` worked: `parent` is the folder to read again, `summary` a
    /// plain sentence for the notice.
    FileOpDone {
        parent: String,
        summary: String,
    },
    /// The answer of `PastePlan`: `existing` are the names already in
    /// `dest`; `refusal` (plain text) says why the paste can't be done.
    PastePlan {
        dest: String,
        mode: PasteMode,
        items: Vec<String>,
        existing: Vec<String>,
        refusal: Option<String>,
    },
    /// The answer of `ReadFile`: the file's facts and its first bytes (at
    /// most 4 MiB); `truncated` says the file is longer. `sha256` (lower-case
    /// hex) is only there when the whole file came.
    FileContent {
        path: String,
        facts: FileFacts,
        bytes: crate::Content<Vec<u8>>,
        truncated: bool,
        sha256: Option<String>,
    },
    /// The answer of `ReadPages`: the bytes from page `first` on (shorter
    /// at the end of the file), and the file's size when they were read.
    FilePages {
        path: String,
        first: u64,
        bytes: crate::Content<Vec<u8>>,
        total: u64,
    },
    /// The answer of `FileProperties` `request`.
    FileProperties {
        request: u64,
        props: Box<FileProperties>,
    },
    /// `FileProperties` `request` for `path` failed.
    FilePropertiesFailed {
        request: u64,
        path: String,
        error: UserError,
    },
    /// The answer of `RecentFiles`: the files under `dir` changed in the
    /// last `minutes`, newest first.
    Recent {
        dir: String,
        minutes: u32,
        listing: RecentListing,
    },
    /// The answer of `SearchSecrets`: what looks like a secret under `dir`,
    /// in at most 2 000 lines; `truncated` says the search stopped at a
    /// limit (findings or output size) and found more.
    SecretFindings {
        dir: String,
        findings: Vec<SecretFinding>,
        truncated: bool,
    },
    /// Matches of `SearchFiles` `request`, in batches of at most 200 in
    /// stream order; the last update has `done` (the stats, with why it
    /// stopped early if it did) and may have no matches.
    FileSearch {
        request: u64,
        matches: crate::Content<Vec<crate::FileMatch>>,
        done: Option<crate::SearchStats>,
    },
    /// Strings of `FileStrings` `request`, in offset order per batch; the
    /// last update has `done`, and `more` when the list was cut (at
    /// `MAX_STRING_RUNS` strings or 1 GiB read).
    FileStrings {
        request: u64,
        runs: crate::Content<Vec<crate::StringRun>>,
        done: bool,
        more: bool,
        /// Why the scan stopped before the file's end (on the last update):
        /// fewer bytes came than the file's size when it started.
        stopped: Option<&'static str>,
    },
    /// `ReadFile` of `path` failed. It carries the path so that the viewer
    /// only takes a failure of the file it waits for.
    FileReadFailed {
        path: String,
        error: UserError,
    },
    /// `ReadBackup` of backup `id` of `path` failed (Compare says why).
    BackupReadFailed {
        path: String,
        id: crate::BackupId,
        error: UserError,
    },
    /// `Launch` `request` ran: `line` is the exact device command line,
    /// `output` its output made plain (at most `MAX_LAUNCH_OUTPUT`; `cut`
    /// when more was dropped), `exit` its exit code (`None` when it was
    /// stopped after `LAUNCH_TIMEOUT`, which the output's last line says, or
    /// ended without one, as a provider file read always does). `binary`:
    /// the output is a hex dump of bytes that weren't text. `hidden`: the
    /// output with what looks like a secret hidden (redacted text, or the
    /// secret's bytes masked in both columns of a hex dump), when it has any.
    LaunchResult {
        request: u64,
        line: crate::LaunchText,
        output: crate::LaunchText,
        exit: Option<i32>,
        cut: bool,
        binary: bool,
        hidden: Option<crate::LaunchText>,
    },
    /// `Launch` `request` was refused (a field, the component, or su
    /// couldn't switch to the shell user) or couldn't start: nothing ran.
    LaunchFailed {
        request: u64,
        error: UserError,
    },
    /// The answer of `ResolveItem`: where `path` really is.
    ItemResolved {
        path: String,
        resolved: String,
    },
    /// The answer of `ClipboardGet` and `ClipboardSet`.
    Clipboard(ClipboardState),
    /// The answers of `ToolCommand::Sim`, refusals included.
    Sim(crate::sim::SimUpdate),
    /// A row of the exported activity sweep, or its end.
    Sweep(crate::SweepUpdate),
    /// The answer of a `ToolCommand::Net` that went through.
    Net(crate::netcond::NetReply),
    /// A `ToolCommand::Net` (`cmd`) was refused or failed.
    NetFailed {
        cmd: crate::netcond::NetCommand,
        error: UserError,
    },
    /// The answer of `AppLinks` or `ReverifyAppLinks` for `package`: each
    /// domain and its state, or why there are none (plain text, such as
    /// `NEEDS_ANDROID_12`).
    AppLinks {
        package: String,
        result: Result<Vec<(String, aemu_adb::AppLinkState)>, String>,
    },
    /// The answer of `InspectScreen`: the nodes in document order and each
    /// window's facts, or why not (plain text, such as `uiautomator`'s
    /// failure as returned).
    Screen(Result<(Vec<crate::UiNode>, crate::WindowReport), String>),
    Processes(Vec<ProcessInfo>),
    /// The answer of `ProcessDetail`.
    ProcessDetail(Box<ProcessDetail>),
    /// The answer of `ProcessProperties`.
    ProcessProperties(Box<ProcessProperties>),
    Logcat(Vec<LogLine>),
    /// The pid of `system_server`, read from the device when a log stream
    /// starts (before its first line); `None` when it could not be told
    /// apart. It is what makes process and ANR lines of the log trustworthy.
    SystemPid(Option<u32>),
    LogcatEnded,
    /// Terminal output bytes (raw: the UI's terminal parses them) of the
    /// session `epoch` (the one `ShellOpened` named: output of an older
    /// session that arrives late is the UI's to ignore).
    ShellData {
        session: ShellId,
        epoch: u64,
        bytes: crate::Content<Vec<u8>>,
    },
    /// The shell session `epoch` is open (always before its first output);
    /// `root` says whether it really runs as root (`id -u` was checked once).
    ShellOpened {
        session: ShellId,
        root: bool,
        epoch: u64,
        /// The `request` of the `OpenShell` this answers.
        request: u64,
    },
    /// The shell of session `epoch` stopped taking input: what is typed
    /// since is dropped, and the session ends if it doesn't recover.
    ShellStalled {
        session: ShellId,
        epoch: u64,
    },
    /// The shell of session `epoch` takes input again after a stall.
    ShellRecovered {
        session: ShellId,
        epoch: u64,
    },
    /// The shell session `epoch` ended.
    ShellEnded {
        session: ShellId,
        epoch: u64,
    },
    /// Output lines of the adb tab's command (stdout and stderr).
    AdbOutput(crate::Content<Vec<String>>),
    /// The adb tab's command ended; `saved` are the new folders in the
    /// exports folder it wrote files to.
    AdbDone {
        exit: AdbExit,
        saved: Vec<PathBuf>,
    },
    /// `AdbRun` was refused or couldn't start: nothing runs, and no
    /// `AdbDone` will follow.
    AdbFailed(UserError),
    /// The answer of `AdbHistory(Load)`: the saved lines, oldest first
    /// (none while "Remember command history" is off).
    AdbHistory(crate::Content<Vec<String>>),
    /// The answer of `ShellHistory(Load)`, like `AdbHistory`.
    ShellHistory(crate::Content<Vec<String>>),
    /// A note for the user about the device (shown like a saved file's,
    /// not as an error), such as `CHROME_FIX_RESTART`.
    Note(String),
    Saved {
        what: String,
        path: PathBuf,
    },
    /// The answer of `PullDatabase`: the private copy of `remote` to open
    /// (read-only). `CloseDatabase(local)` deletes it.
    DatabaseCopy {
        remote: String,
        local: PathBuf,
    },
    /// The answer of `EditDatabase`: the edit copy, taken with its app
    /// stopped. `CloseDatabase(paths.work)` deletes it.
    DatabaseEditCopy(Box<DbEditCopy>),
    /// `EditDatabase` for `path` and `request` failed; nothing is kept.
    DatabaseEditFailed {
        path: String,
        request: u64,
        error: UserError,
    },
    /// The action with this key (see `ToolCommand::action_key`) is over,
    /// whatever its other updates said.
    ActionEnded(String),
    /// Bytes copied so far by the running transfer.
    Progress {
        /// The action's key (see `ToolCommand::action_key`).
        key: String,
        bytes: u64,
    },
    /// adbd restarted (a snapshot was loaded): what the tabs show may be out
    /// of date and streams were ended.
    DeviceReset,
    Done(String),
    /// A command failed, or the device had an error of its own (Rotate,
    /// input, its screen): shown as the device window's notice.
    Failed(UserError),
    /// `ListApps` failed (a plain `Failed` could answer any command; the
    /// Apps tab must know its list won't come).
    AppsFailed(UserError),
    /// Frida's Unpin of `package` was refused or failed before its run was
    /// listed: shown as the device window's notice, and only that app's
    /// TLS rejections card stops waiting.
    UnpinFailed {
        package: String,
        error: UserError,
    },
    /// `AppDetail` of `package` failed: the detail view stops waiting.
    AppDetailFailed {
        package: String,
        error: UserError,
    },
    /// `StartLogcat` failed: no stream is running, and no `LogcatEnded`
    /// will follow.
    LogcatFailed(UserError),
    /// `ListProcesses` failed: the Processes tab stops waiting for a list.
    ProcessesFailed(UserError),
    /// `ProcessDetail` failed for `pid`.
    ProcessDetailFailed {
        pid: u32,
        error: UserError,
    },
    /// `ProcessProperties` failed for `pid`.
    ProcessPropertiesFailed {
        pid: u32,
        error: UserError,
    },
    /// `OpenShell` of `session` failed: no session runs there, and no
    /// `ShellEnded` will follow. `request` is the open's own number.
    ShellFailed {
        session: ShellId,
        request: u64,
        error: UserError,
    },
    /// `ListFiles` of `path` failed: the Files tab stops waiting for it.
    FilesFailed {
        path: String,
        error: UserError,
    },
    /// `SaveFile` (or `RestoreBackup`) `request` wrote `path`, and the
    /// device's file now has the SHA-256 `sha256`. `backup` is the backup
    /// made first, if one was; `pruned` older backups were removed to stay
    /// within the caps.
    FileSaved {
        path: String,
        request: u64,
        sha256: String,
        backup: Option<crate::BackupInfo>,
        pruned: u32,
    },
    /// `SaveFile` `request` wasn't written: the file changed on the device
    /// since it was opened (`CHANGED_ON_DEVICE`).
    SaveConflict {
        path: String,
        request: u64,
    },
    /// `SaveFile` or `RestoreBackup` `request` failed. `touched`: the
    /// in-place write started (or may have), so Restore backup is offered;
    /// the edits stay open either way.
    SaveFailed {
        path: String,
        request: u64,
        error: UserError,
        touched: bool,
    },
    /// `SaveDatabase` `request` wrote the copy to `path` and checked it:
    /// `baseline` is the device's state now (the main file's SHA-256, no
    /// `-wal` or `-journal`), `backup` the record of what was there
    /// before, and `pruned` the older backups that made room for it. The
    /// app was not restarted (`saved_text`). `baseline_kept` is false when
    /// the edit copy's `base/` couldn't be made the new baseline: the copy
    /// should be closed and opened again (a Discard would bring back the
    /// state before this save).
    ///
    /// As the answer of `RestoreDatabase`, `baseline` is the device's
    /// state after the restore (it may name a `-wal` and a `-journal`) and
    /// `baseline_kept` is always false: it describes the device only and
    /// must never become an open edit copy's baseline (a later Save would
    /// then overwrite the restored state without a conflict); an open
    /// copy of that database is to be opened again.
    DatabaseSaved {
        path: String,
        request: u64,
        baseline: DbHashes,
        backup: crate::BackupInfo,
        pruned: u32,
        baseline_kept: bool,
    },
    /// `CloseDatabase(local)` was refused: a save of that copy is running.
    DatabaseCloseRefused {
        local: PathBuf,
        error: UserError,
    },
    /// `SaveDatabase` `request` wasn't written: these files of the
    /// database changed on the device since the edit copy was taken
    /// ("Overwrite anyway" or "Cancel").
    DatabaseConflict {
        path: String,
        request: u64,
        changed: Vec<crate::DbPart>,
    },
    /// `SaveDatabase` (or `RestoreDatabase`) `request` failed; `outcome`
    /// says what the device holds now (untouched, the backup written back,
    /// or neither). A backup may have been taken (and older ones pruned)
    /// even when nothing was written: list the backups again after it.
    DatabaseSaveFailed {
        path: String,
        request: u64,
        error: UserError,
        outcome: DbSaveOutcome,
    },
    /// The answer of `ListBackups`.
    Backups {
        path: String,
        list: Vec<crate::BackupInfo>,
    },
    /// The answer of `ReadBackup`.
    BackupContent {
        path: String,
        id: crate::BackupId,
        bytes: crate::Content<Vec<u8>>,
    },
}

tokio::task_local! {
    /// The byte counter of the transfer a task runs (see `Target::progress`).
    static PROGRESS: std::sync::Arc<std::sync::atomic::AtomicU64>;
    /// The cancel signal of the transfer a task runs.
    static CANCEL: std::sync::Arc<Cancel>;
}

/// A request to stop a transfer: a flag for blocking code and a wake-up for
/// async code.
#[derive(Default)]
pub(crate) struct Cancel {
    flag: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl Cancel {
    pub(crate) fn cancel(&self) {
        self.flag.store(true, std::sync::atomic::Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// The flag, for blocking code to look at between steps.
    pub(crate) fn flag(&self) -> &std::sync::atomic::AtomicBool {
        &self.flag
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.flag.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Completes once the transfer is cancelled.
    pub(crate) async fn cancelled(&self) {
        loop {
            let waiting = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            waiting.await;
        }
    }
}

/// The cancel signal of the running transfer (a fresh, never-set one when the
/// code doesn't run as a transfer).
pub(crate) fn cancel_signal() -> std::sync::Arc<Cancel> {
    CANCEL.try_with(Clone::clone).unwrap_or_default()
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
    /// Bytes copied so far by the transfer this target is for.
    pub progress: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// The adb binary and serial of running device `id`, and its adbd generation:
/// no root is asked for.
pub(crate) async fn plain_target(
    core: &SharedCore,
    id: &str,
) -> Result<(Adb, String, u64), UserError> {
    let (port, generation) = core
        .live()
        .get(id)
        .filter(|l| l.state == RunState::Running)
        .and_then(|l| Some((l.console_port?, l.generation)))
        .ok_or_else(|| not_running(id))?;
    let adb = core.ensure_adb_quiet().await.ok_or_else(|| {
        uerr(
            "adb isn't available",
            "Install Android SDK Platform-Tools from Components.",
            "",
        )
    })?;
    Ok((adb, serial_for_console_port(port), generation))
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
    let (adb, serial, generation) = plain_target(core, id).await?;
    let kind = devices::find_avd(core, id)?.meta.kind;
    let root = match kind {
        DeviceKind::PlayStore => false,
        DeviceKind::Research => ensure_rooted(core, &adb, id, &serial, generation).await?,
    };
    let progress = PROGRESS.try_with(Clone::clone).unwrap_or_default();
    Ok(Target {
        adb,
        serial,
        kind,
        root,
        generation,
        progress,
    })
}

/// Why a search or strings list ended at once: it was refused before it
/// started (the `Failed` notice beside it says what went wrong).
const REQUEST_REFUSED: &str = "it couldn't start";

/// How long a root script cut off by an adbd restart waits before the
/// device is asked again.
const CUT_OFF_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);
/// Longest wait for the device to answer again after that.
const CUT_OFF_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// A fresh target after a root script's output was cut off (adbd or the
/// emulator's adb link restarted while it ran, as in the first seconds after
/// a quick boot): waits until the device answers again, then makes sure
/// adbd is root for the current generation. `adb root` is only issued (under
/// the root lock, by [`ensure_rooted`]) when adbd no longer runs as root, so
/// it never cuts off another job's root script.
pub(crate) async fn target_after_cut(core: &SharedCore, id: &str) -> Result<Target, UserError> {
    tokio::time::sleep(CUT_OFF_PAUSE).await;
    let (adb, serial, generation) = plain_target(core, id).await?;
    if let Err(e) = adb.wait_boot_completed(&serial, CUT_OFF_WAIT).await {
        tracing::info!(
            device = id,
            "device not answering after a cut-off script: {e}"
        );
    }
    let root = adb
        .shell(&serial, &["id", "-u"])
        .await
        .is_ok_and(|uid| uid.trim() == "0");
    if !root
        && let Some(l) = core
            .live()
            .get_mut(id)
            .filter(|l| l.generation == generation)
    {
        l.rooted = false;
    }
    target(core, id).await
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
    emit(core, id, ToolUpdate::DeviceReset);
    if logcat {
        emit(core, id, ToolUpdate::LogcatEnded);
    }
    for (session, epoch) in shell {
        emit(core, id, ToolUpdate::ShellEnded { session, epoch });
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
    shell_input: Option<tokio::sync::mpsc::UnboundedReceiver<shell::ShellMsg>>,
    /// The adb tab command being started (see `Live::adb_cmd`).
    adb: Option<(u64, std::sync::Arc<tokio::sync::Notify>)>,
}

impl Ticket {
    /// The (epoch, stop signal) of an adb tab command, if this is one.
    fn adb(&self) -> Option<(u64, std::sync::Arc<tokio::sync::Notify>)> {
        self.adb.clone()
    }
}

/// A device's runtime entry ended with `copies`: its edit copies are kept
/// for its next run (see [`KeptCopies`]); the browse copies come back for
/// the caller to drop outside the live lock.
#[must_use = "drop the browse copies outside the lock"]
pub(crate) fn park_copies(core: &SharedCore, id: &str, copies: Vec<DbCopy>) -> Vec<DbCopy> {
    core.kept_db_copies.keep(id, copies)
}

/// A new runtime entry of device `id`, with the edit copies kept from its
/// last run.
pub(crate) fn with_kept_copies(core: &SharedCore, id: &str, mut entry: Live) -> Live {
    entry.db_copies.extend(core.kept_db_copies.take(id));
    entry
}

/// Runs a tool command in the background and answers with `Event::Tool`.
/// Stopping, closing and typing into the shell are done right here.
pub(crate) fn handle(core: &SharedCore, id: String, cmd: ToolCommand) {
    // Route playback is settled here, in arrival order: a Stop right
    // after a Play finds it.
    let cmd = match cmd {
        ToolCommand::Sim(c) if c.kind().is_route() => {
            for u in crate::sim::run_route(core, &id, c) {
                emit(core, &id, u);
            }
            return;
        }
        // So is the sweep: a Stop right after a Start finds it.
        ToolCommand::Sweep(c) => {
            for u in crate::sweep_activities::handle(core, &id, c) {
                emit(core, &id, u);
            }
            return;
        }
        cmd => cmd,
    };
    let mut ticket = Ticket::default();
    match &cmd {
        ToolCommand::StartLogcat { .. } | ToolCommand::StartLogcatSince { .. } => {
            if let Some(l) = core.live().get_mut(&id) {
                l.logcat_epoch = next_epoch();
                ticket.epoch = l.logcat_epoch;
            }
        }
        ToolCommand::OpenShell {
            session, request, ..
        } => {
            let mut live = core.live();
            match live.get_mut(&id).map(|l| l.shell_mut(*session)) {
                Some(Some(slot)) => {
                    slot.epoch = next_epoch();
                    ticket.epoch = slot.epoch;
                    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                    slot.input = Some(tx);
                    ticket.shell_input = Some(rx);
                }
                // Past the session limit: refused before any adb runs.
                Some(None) => {
                    drop(live);
                    let update = ToolUpdate::ShellFailed {
                        session: *session,
                        request: *request,
                        error: shell::too_many(),
                    };
                    emit(core, &id, update);
                    return;
                }
                None => {}
            }
        }
        ToolCommand::CloseShell { session } => {
            if let Some(l) = core.live().get_mut(&id) {
                l.stop_shell(*session);
            }
            return;
        }
        ToolCommand::StopLogcat | ToolCommand::CloseAll => {
            // Database copies are deleted after the lock is let go.
            let mut copies = Vec::new();
            let mut copying = Vec::new();
            if let Some(l) = core.live().get_mut(&id) {
                match cmd {
                    ToolCommand::StopLogcat => l.stop_logcat(),
                    _ => {
                        l.stop_tools();
                        copies = std::mem::take(&mut l.db_copies);
                        // A copy still on its way has nobody to open it, a
                        // backup nobody to confirm or stop it, and a search
                        // nobody to read its findings.
                        let epochs: Vec<u64> = l
                            .transfers
                            .iter()
                            .filter(|(_, t)| {
                                keys::is_db_copy(&t.key)
                                    || keys::is_db_edit(&t.key)
                                    || backup::is_backup_key(&t.key)
                                    || keys::is_search(&t.key)
                            })
                            .map(|(e, _)| *e)
                            .collect();
                        copying.extend(epochs.iter().filter_map(|e| l.transfers.remove(e)));
                    }
                }
            }
            for t in copying {
                t.cancel.cancel();
                if let Some(task) = t.task
                    && !t.graceful
                {
                    task.abort();
                }
            }
            drop(copies);
            // The window closed: the copies kept through a stop go too.
            if matches!(cmd, ToolCommand::CloseAll) {
                drop(core.kept_db_copies.take(&id));
            }
            return;
        }
        ToolCommand::CloseDatabase(local) => {
            // A copy being saved stays until the save ends.
            let copy = {
                let mut live = core.live();
                match live.get_mut(&id) {
                    Some(l) if l.db_copy_saving(local) => Err(()),
                    Some(l) => Ok(l.take_db_copy(local)),
                    None => Ok(None),
                }
            };
            match copy {
                Ok(Some(copy)) => drop(copy),
                // A stopped device's view closed: its kept copy goes.
                Ok(None) => drop(core.kept_db_copies.remove(&id, local)),
                Err(()) => emit(
                    core,
                    &id,
                    ToolUpdate::DatabaseCloseRefused {
                        local: local.clone(),
                        error: uerr("The database is being saved", dbsave::SAVE_RUNNING, ""),
                    },
                ),
            }
            return;
        }
        ToolCommand::CancelTransfer => {
            // The file transfers; a search and a backup have their own stop
            // (`CancelAction`).
            cancel_registered(
                core,
                &id,
                |key| !keys::is_search(key) && !backup::is_backup_key(key),
                "Cancelled",
            );
            return;
        }
        ToolCommand::CancelAction(key) => {
            let note = if key == SEARCH_KEY || keys::search_request(key).is_some() {
                "Search stopped"
            } else if backup::is_backup_key(key) {
                "Backup stopped"
            } else {
                "Stopped"
            };
            cancel_registered(core, &id, |k| k == key, note);
            return;
        }
        ToolCommand::BackupApp(package) => {
            // One at a time, settled here (commands arrive in order).
            let running: Option<String> = core.live().get(&id).and_then(|l| {
                l.transfers
                    .values()
                    .find(|t| backup::is_backup_key(&t.key))
                    .map(|t| t.key.clone())
            });
            if let Some(running) = running {
                emit(core, &id, ToolUpdate::Failed(backup::already_running()));
                // The refused action is over, unless it is the running one
                // (whose busy state the UI keeps).
                let key = backup_key(package);
                if key != running {
                    emit(core, &id, ToolUpdate::ActionEnded(key));
                }
                return;
            }
        }
        ToolCommand::ShellInput { session, bytes } => {
            if let Err(e) = shell::queue_input(core, &id, *session, bytes) {
                emit(core, &id, ToolUpdate::Failed(e));
            }
            return;
        }
        ToolCommand::ShellResize {
            session,
            rows,
            cols,
        } => {
            // A resize with no session open is nothing to report.
            shell::queue_resize(core, &id, *session, *rows, *cols);
            return;
        }
        ToolCommand::AdbHistory(op) => {
            crate::history::run(core, id, crate::HistoryKind::Adb, op.clone());
            return;
        }
        ToolCommand::ShellHistory(op) => {
            crate::history::run(core, id, crate::HistoryKind::Shell, op.clone());
            return;
        }
        ToolCommand::AdbStop => {
            if let Some(c) = core.live().get(&id).and_then(|l| l.adb_cmd.as_ref()) {
                c.stop.notify_one();
            }
            return;
        }
        ToolCommand::AdbRun(_) => {
            // One command at a time, settled here (commands arrive in order).
            let busy = core.live().get(&id).is_some_and(|l| l.adb_cmd.is_some());
            if busy {
                emit(
                    core,
                    &id,
                    ToolUpdate::AdbFailed(uerr(
                        "A command is still running",
                        "Wait for it to end, or press Stop.",
                        "",
                    )),
                );
                return;
            }
            ticket.adb = Some((next_epoch(), Default::default()));
        }
        _ => {}
    }
    let core = core.clone();
    let lists_apps = matches!(cmd, ToolCommand::ListApps { .. });
    let starts_logcat = matches!(
        cmd,
        ToolCommand::StartLogcat { .. } | ToolCommand::StartLogcatSince { .. }
    );
    let detail_of = match &cmd {
        ToolCommand::AppDetail(package) => Some(package.clone()),
        _ => None,
    };
    let facts_of = match &cmd {
        ToolCommand::RejectionFacts { package } => Some(package.clone()),
        _ => None,
    };
    let analysis = match &cmd {
        ToolCommand::AnalyzeApp(_, rid) | ToolCommand::AnalyzeApkFile(_, rid) => Some(*rid),
        _ => None,
    };
    let lists_processes = matches!(cmd, ToolCommand::ListProcesses);
    let detail_pid = match &cmd {
        ToolCommand::ProcessDetail(pid) => Some(*pid),
        _ => None,
    };
    let props_pid = match &cmd {
        ToolCommand::ProcessProperties(pid) => Some(*pid),
        _ => None,
    };
    let opens_shell = match &cmd {
        ToolCommand::OpenShell {
            session, request, ..
        } => Some((*session, *request)),
        _ => None,
    };
    let listed_path = match &cmd {
        ToolCommand::ListFiles(path) => Some(path.clone()),
        _ => None,
    };
    let read_path = match &cmd {
        ToolCommand::ReadFile { path } | ToolCommand::ReadPages { path, .. } => Some(path.clone()),
        _ => None,
    };
    let backup_read = match &cmd {
        ToolCommand::ReadBackup { path, id } => Some((path.clone(), id.clone())),
        _ => None,
    };
    let launch_request = match &cmd {
        ToolCommand::Launch { request, .. } => Some(*request),
        _ => None,
    };
    let props_path = match &cmd {
        ToolCommand::FileProperties { request, path, .. } => Some((*request, path.clone())),
        _ => None,
    };
    // A search or strings list refused before its stream started still
    // ends its request (its waiter has no other way to learn it).
    let ends_request = match &cmd {
        ToolCommand::SearchFiles { request, .. } => Some((*request, false)),
        ToolCommand::FileStrings { request, .. } => Some((*request, true)),
        _ => None,
    };
    let adb = ticket.adb();
    let is_adb = adb.is_some();
    let shell_epoch = ticket.epoch;
    let action_key = cmd.action_key();
    // A transfer is registered before it starts; its byte counter reaches the
    // adb call through `PROGRESS`.
    let transfer = if cmd.is_transfer() {
        let epoch = next_epoch();
        let bytes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let key = action_key.clone().unwrap_or_default();
        let cancel = std::sync::Arc::new(Cancel::default());
        match core.live().get_mut(&id) {
            Some(l) => {
                l.transfers.insert(
                    epoch,
                    crate::state::TransferHandle {
                        task: None,
                        key,
                        cancel: cancel.clone(),
                        graceful: cmd.stops_itself(),
                        analysis,
                    },
                );
            }
            None => {
                // Answered like any refusal (a search's request ends too),
                // and the action ends.
                for u in not_live_updates(&id, analysis, ends_request, key) {
                    // An edit copy's refusal carries its request.
                    let u = match (&cmd, u) {
                        (
                            ToolCommand::EditDatabase { path, request },
                            ToolUpdate::Failed(error),
                        ) => ToolUpdate::DatabaseEditFailed {
                            path: path.clone(),
                            request: *request,
                            error,
                        },
                        (_, u) => u,
                    };
                    emit(&core, &id, u);
                }
                return;
            }
        }
        Some((epoch, bytes, cancel))
    } else {
        None
    };
    let needs_go = is_adb || transfer.is_some();
    // An adb tab command waits for the go-ahead, so that it cannot end before
    // it is registered (and then leave a stale registration behind).
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let transfer_in_task = transfer.clone();
    let task = tokio::spawn({
        let (core, id) = (core.clone(), id.clone());
        let transfer = transfer_in_task;
        async move {
            if needs_go && go_rx.await.is_err() {
                return;
            }
            let ticks = transfer.as_ref().map(|(_, bytes, _)| bytes.clone());
            let counter = ticks.clone().unwrap_or_default();
            let signal = transfer
                .as_ref()
                .map(|(_, _, c)| c.clone())
                .unwrap_or_default();
            let work = CANCEL.scope(
                signal,
                PROGRESS.scope(counter, run(&core, &id, cmd, ticket)),
            );
            tokio::pin!(work);
            let mut every = tokio::time::interval(Duration::from_millis(500));
            let mut ticking = ticks.is_some();
            let result = loop {
                tokio::select! {
                    r = &mut work => break r,
                    _ = every.tick(), if ticking => {
                        // A cancelled transfer (one that cleans up after
                        // itself still runs) shows no more progress.
                        let registered = transfer.as_ref().is_some_and(|(epoch, _, cancel)| {
                            !cancel.is_cancelled()
                                && core
                                    .live()
                                    .get(&id)
                                    .is_some_and(|l| l.transfers.contains_key(epoch))
                        });
                        if !registered {
                            ticking = false;
                            continue;
                        }
                        if let Some(b) = &ticks {
                            emit(&core, &id, ToolUpdate::Progress {
                                key: action_key.clone().unwrap_or_default(),
                                bytes: b.load(std::sync::atomic::Ordering::Relaxed),
                            });
                        }
                    }
                }
            };
            let mut updates = match result {
                Ok(u) => u,
                Err(reason) if analysis.is_some() => vec![ToolUpdate::AppReportFailed {
                    id: analysis.unwrap_or_default(),
                    reason,
                }],
                Err(e) if is_adb => vec![ToolUpdate::AdbFailed(e)],
                Err(e) if lists_apps => vec![ToolUpdate::AppsFailed(e)],
                Err(e) if detail_of.is_some() => vec![ToolUpdate::AppDetailFailed {
                    package: detail_of.unwrap_or_default(),
                    error: e,
                }],
                Err(error) if facts_of.is_some() => vec![ToolUpdate::RejectionFactsFailed {
                    package: facts_of.unwrap_or_default(),
                    error,
                }],
                Err(e) if starts_logcat => vec![ToolUpdate::LogcatFailed(e)],
                Err(e) if lists_processes => vec![ToolUpdate::ProcessesFailed(e)],
                Err(error) if detail_pid.is_some() => vec![ToolUpdate::ProcessDetailFailed {
                    pid: detail_pid.unwrap_or_default(),
                    error,
                }],
                Err(error) if props_pid.is_some() => vec![ToolUpdate::ProcessPropertiesFailed {
                    pid: props_pid.unwrap_or_default(),
                    error,
                }],
                Err(error) if opens_shell.is_some() => {
                    let (session, request) = opens_shell.unwrap_or_default();
                    vec![ToolUpdate::ShellFailed {
                        session,
                        request,
                        error,
                    }]
                }
                Err(error) if props_path.is_some() => {
                    let (request, path) = props_path.unwrap_or_default();
                    vec![ToolUpdate::FilePropertiesFailed {
                        request,
                        path,
                        error,
                    }]
                }
                Err(error) if launch_request.is_some() => vec![ToolUpdate::LaunchFailed {
                    request: launch_request.unwrap_or_default(),
                    error,
                }],
                Err(error) if backup_read.is_some() => match backup_read {
                    Some((path, id)) => vec![ToolUpdate::BackupReadFailed { path, id, error }],
                    None => vec![ToolUpdate::Failed(error)],
                },
                Err(error) if read_path.is_some() => vec![ToolUpdate::FileReadFailed {
                    path: read_path.unwrap_or_default(),
                    error,
                }],
                Err(e) if ends_request.is_some() => {
                    let (request, strings) = ends_request.unwrap_or_default();
                    vec![
                        ToolUpdate::Failed(e),
                        request_end(request, strings, REQUEST_REFUSED),
                    ]
                }
                Err(e) => vec![match listed_path {
                    Some(path) => ToolUpdate::FilesFailed { path, error: e },
                    None => ToolUpdate::Failed(e),
                }],
            };
            // The slot is freed before the answer goes out (a cancel that
            // came first already took it and said so).
            let mut ended = true;
            if let Some((epoch, _, _)) = &transfer {
                let mine = core
                    .live()
                    .get_mut(&id)
                    .is_some_and(|l| l.transfers.remove(epoch).is_some());
                if !mine {
                    // A database copied just before the cancel isn't wanted:
                    // its copy goes and it isn't announced.
                    updates.retain(|u| match u {
                        ToolUpdate::DatabaseCopy { local, .. } => {
                            let copy = core.live().get_mut(&id).and_then(|l| l.take_db_copy(local));
                            drop(copy);
                            false
                        }
                        ToolUpdate::DatabaseEditCopy(edit) => {
                            let copy = core
                                .live()
                                .get_mut(&id)
                                .and_then(|l| l.take_db_copy(&edit.paths.work));
                            drop(copy);
                            false
                        }
                        _ => true,
                    });
                    // Cancelled: the cancel already said so.
                    ended = false;
                    if action_key.as_deref().is_some_and(keys::is_search) {
                        // A stopped search never answers.
                        return;
                    }
                    if action_key.as_deref().is_some_and(backup::is_backup_key) {
                        // Nor does a stopped backup; one that was published
                        // just before the stop isn't wanted.
                        for u in &updates {
                            if let ToolUpdate::Saved { path, .. } = u {
                                backup::remove_published(path);
                            }
                        }
                        return;
                    }
                }
            }
            for update in updates {
                emit(&core, &id, update);
            }
            if ended && let Some(key) = action_key {
                emit(&core, &id, ToolUpdate::ActionEnded(key));
            }
        }
    });
    if let Some((epoch, _, _)) = &transfer {
        let mut live = core.live();
        match live.get_mut(&id).and_then(|l| l.transfers.get_mut(epoch)) {
            Some(t) => {
                t.task = Some(task.abort_handle());
                let _ = go_tx.send(());
            }
            None => task.abort(),
        }
        return;
    }
    if let Some((session, _)) = opens_shell
        && let Some(slot) = core
            .live()
            .get_mut(&id)
            .and_then(|l| l.shell_mut(session))
            .filter(|s| s.epoch == shell_epoch)
    {
        slot.opening = Some(task.abort_handle());
    }
    if let Some((epoch, stop)) = adb {
        let mut live = core.live();
        match live.get_mut(&id) {
            Some(l) => {
                l.adb_cmd = Some(crate::state::AdbCmdHandle {
                    task: task.abort_handle(),
                    stop,
                    epoch,
                });
                let _ = go_tx.send(());
            }
            None => task.abort(),
        }
    }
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
        ToolCommand::AppDetail(pkg) => one(apps::detail(core, id, &pkg).await),
        ToolCommand::AnalyzeApp(pkg, rid) => {
            one(crate::apkscan::analyze_app(core, id, &pkg, rid).await)
        }
        ToolCommand::AnalyzeApkFile(path, rid) => {
            one(crate::apkscan::analyze_file(core, path, rid).await)
        }
        ToolCommand::RejectionFacts { package } => {
            one(crate::apkscan::rejection_facts(core, id, &package).await)
        }
        ToolCommand::SetPermission {
            package,
            permission,
            grant,
        } => one(apps::set_permission(core, id, &package, &permission, grant).await),
        ToolCommand::SetAppOp { package, op, mode } => {
            one(apps::set_app_op(core, id, &package, &op, mode).await)
        }
        ToolCommand::App { package, action } => {
            one(apps::control(core, id, &package, action).await)
        }
        ToolCommand::ExportApk(pkg) => one(apps::export_apk(core, id, &pkg).await),
        ToolCommand::ExportAppData(pkg) => one(apps::export_app_data(core, id, &pkg).await),
        ToolCommand::BackupApp(pkg) => backup::backup_app(core, id, &pkg).await,
        ToolCommand::ListFiles(path) => files::list(core, id, &path).await,
        ToolCommand::FileOp(op) => files::file_op(core, id, op).await,
        ToolCommand::PastePlan { items, dest, mode } => {
            one(files::paste_plan(core, id, items, dest, mode).await)
        }
        ToolCommand::Paste {
            items,
            dest,
            mode,
            replace,
        } => files::paste(core, id, items, dest, mode, replace).await,
        ToolCommand::ResolveItem(path) => files::resolve_item(core, id, &path).await,
        ToolCommand::ReadFile { path } => fileread::read_file(core, id, &path).await,
        ToolCommand::ReadPages { path, first, count } => {
            fileread::read_pages(core, id, &path, first, count).await
        }
        ToolCommand::FileProperties {
            request,
            path,
            hashes,
            totals,
        } => props::file_properties(core, id, request, &path, hashes, totals).await,
        ToolCommand::RecentFiles { dir, minutes } => {
            search::recent_files(core, id, &dir, minutes).await
        }
        ToolCommand::SearchSecrets { dir } => search::search_secrets(core, id, &dir).await,
        ToolCommand::SearchFiles { spec, request } => {
            searchcmd::search_files(core, id, spec, request).await
        }
        ToolCommand::FileStrings {
            path,
            min_len,
            request,
        } => searchcmd::file_strings(core, id, &path, min_len, request).await,
        ToolCommand::Pull(remote) => files::pull(core, id, &remote).await,
        ToolCommand::PullFolder(remote) => files::pull_folder(core, id, &remote).await,
        ToolCommand::Download { items, dest } => files::download(core, id, &items, &dest).await,
        ToolCommand::Push { local, remote_dir } => files::push(core, id, &local, &remote_dir).await,
        ToolCommand::Sim(c) => Ok(crate::sim::run(core, id, c).await),
        ToolCommand::Net(c) => Ok(crate::netcond::run(core, id, c).await),
        ToolCommand::AppLinks(package) => {
            Ok(vec![crate::deeplinks::run(core, id, &package, false).await])
        }
        ToolCommand::ReverifyAppLinks(package) => {
            Ok(vec![crate::deeplinks::run(core, id, &package, true).await])
        }
        ToolCommand::InspectScreen => Ok(vec![ToolUpdate::Screen(
            crate::uitree::inspect(core, id).await,
        )]),
        ToolCommand::ClipboardGet => clipboard::get(core, id).await,
        ToolCommand::ClipboardSet(text) => clipboard::set(core, id, text.as_str()).await,
        ToolCommand::ListProcesses => processes::list(core, id).await,
        ToolCommand::ProcessDetail(pid) => processes::detail(core, id, pid).await,
        ToolCommand::ProcessProperties(pid) => processes::properties(core, id, pid).await,
        ToolCommand::KillProcess(pid) => processes::kill(core, id, pid).await,
        ToolCommand::StartLogcat { buffers } => {
            logcat::start(core, id, ticket.epoch, None, &buffers)
                .await
                .map(|()| vec![])
        }
        ToolCommand::StartLogcatSince { since, buffers } => {
            logcat::start(core, id, ticket.epoch, Some(&since), &buffers)
                .await
                .map(|()| vec![])
        }
        ToolCommand::ClearLogcat => one(logcat::clear(core, id).await),
        ToolCommand::OpenShell {
            session,
            rows,
            cols,
            request,
        } => match ticket.shell_input {
            Some(rx) => {
                let o = shell::Opening {
                    session,
                    epoch: ticket.epoch,
                    request,
                };
                shell::open(core, id, o, rx, (rows, cols))
                    .await
                    .map(|()| vec![])
            }
            None => Err(not_running(id)),
        },
        ToolCommand::AdbRun(line) => match ticket.adb {
            Some((epoch, stop)) => adbcmd::run(core, id, &line, epoch, stop).await,
            None => Err(not_running(id)),
        },
        ToolCommand::SaveLog(text) => one(logcat::save(core, id, text).await),
        ToolCommand::SaveText { stem, ext, text } => {
            one(files::save_text(core, id, &stem, &ext, text).await)
        }
        ToolCommand::PullDatabase(remote) => dbcopy::pull_database(core, id, &remote).await,
        ToolCommand::ExportDatabaseFile { local, dest } => {
            one(dbcopy::export_database_file(core, id, local, dest).await)
        }
        ToolCommand::EditDatabase { path, request } => {
            Ok(vec![dbcopy::edit_database(core, id, &path, request).await])
        }
        ToolCommand::SaveFile(req) => Ok(vec![save::save_file(core, id, req).await]),
        ToolCommand::SaveDatabase(req) => Ok(vec![dbsave::save_database(core, id, req).await]),
        ToolCommand::RestoreBackup {
            path,
            id: backup,
            pinned,
            request,
        } => Ok(vec![
            save::restore(core, id, path, backup, &pinned, request).await,
        ]),
        ToolCommand::RestoreDatabase {
            path,
            id: backup,
            pinned,
            request,
        } => {
            let req = dbsave::DbRestoreRequest {
                path,
                id: backup,
                pinned,
                request,
            };
            Ok(vec![dbsave::restore_database(core, id, req).await])
        }
        ToolCommand::ListBackups { path } => Ok(vec![save::list_backups(core, id, path).await]),
        ToolCommand::ReadBackup { path, id: backup } => {
            one(save::read_backup(core, id, path, backup).await)
        }
        ToolCommand::Launch { spec, request } => {
            one(crate::launcher::launch(core, id, &spec, request).await)
        }
        // Done in `handle`.
        ToolCommand::Sweep(_)
        | ToolCommand::ShellInput { .. }
        | ToolCommand::ShellResize { .. }
        | ToolCommand::StopLogcat
        | ToolCommand::CloseShell { .. }
        | ToolCommand::AdbStop
        | ToolCommand::AdbHistory(_)
        | ToolCommand::ShellHistory(_)
        | ToolCommand::CancelTransfer
        | ToolCommand::CancelAction(_)
        | ToolCommand::CloseDatabase(_)
        | ToolCommand::CloseAll => Ok(vec![]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command refused because the device left before it was registered
    /// still ends its request, with the refusal's reason.
    #[test]
    fn not_live_refusal_ends_search() {
        let ups = not_live_updates("d", None, Some((7, false)), keys::search_files_for(7));
        assert!(
            matches!(&ups[0], ToolUpdate::Failed(e) if e.title == not_running("d").title),
            "{ups:?}"
        );
        assert!(
            ups.iter().any(|u| matches!(u,
                ToolUpdate::FileSearch { request: 7, done: Some(s), .. }
                    if s.stopped == Some(REQUEST_REFUSED))),
            "{ups:?}"
        );
        assert!(
            matches!(ups.last(), Some(ToolUpdate::ActionEnded(k)) if *k == keys::search_files_for(7))
        );
        let ups = not_live_updates("d", None, Some((8, true)), keys::file_strings());
        assert!(
            ups.iter().any(|u| matches!(
                u,
                ToolUpdate::FileStrings {
                    request: 8,
                    done: true,
                    stopped: Some(_),
                    ..
                }
            )),
            "{ups:?}"
        );
        // Another command: the refusal and its end only.
        let ups = not_live_updates("d", None, None, "pull:/a".into());
        assert_eq!(ups.len(), 2, "{ups:?}");
    }

    #[test]
    fn search_keys_are_one_per_request() {
        assert_ne!(keys::search_files_for(1), keys::search_files_for(2));
        assert!(keys::is_search(&keys::search_files_for(1)));
        let cmd = ToolCommand::SearchFiles {
            spec: crate::FileSearchSpec::default(),
            request: 9,
        };
        assert_eq!(cmd.action_key(), Some(keys::search_files_for(9)));
    }

    #[test]
    fn download_is_one_transfer_key() {
        let a = ToolCommand::Download {
            items: vec![DownloadItem {
                path: "/sdcard/a".into(),
                folder: false,
            }],
            dest: DownloadDest::Folder("/tmp/x".into()),
        };
        let b = ToolCommand::Download {
            items: vec![],
            dest: DownloadDest::File("/tmp/y/z".into()),
        };
        assert_eq!(keys::download(), "download");
        assert_eq!(a.action_key().as_deref(), Some("download"));
        assert_eq!(a.action_key(), b.action_key());
        assert!(a.is_transfer());
        assert!(a.stops_itself());
    }

    /// A permission or app-op change is an action like the others: its
    /// control shows busy and can't be used twice at once.
    #[test]
    fn app_setting_changes_have_an_action_key() {
        let grant = ToolCommand::SetPermission {
            package: "com.a.b".into(),
            permission: "android.permission.CAMERA".into(),
            grant: true,
        };
        let op = ToolCommand::SetAppOp {
            package: "com.a.b".into(),
            op: "CAMERA".into(),
            mode: AppOpMode::Deny,
        };
        assert!(grant.action_key().is_some());
        assert_eq!(grant.action_key(), op.action_key(), "one change at a time");
    }

    /// File contents, shell output and typed input, adb output and history
    /// lines never show in a debug print: only their sizes do.
    #[test]
    fn content_shows_only_its_size_in_debug() {
        let secret = "token=hunter2";
        let updates = [
            ToolUpdate::FileContent {
                path: "/sdcard/a".into(),
                facts: FileFacts::default(),
                bytes: secret.as_bytes().to_vec().into(),
                truncated: false,
                sha256: None,
            },
            ToolUpdate::ShellData {
                session: ShellId(0),
                epoch: 1,
                bytes: secret.as_bytes().to_vec().into(),
            },
            ToolUpdate::AdbOutput(vec![secret.to_owned()].into()),
            ToolUpdate::AdbHistory(vec![secret.to_owned()].into()),
            ToolUpdate::ShellHistory(vec![secret.to_owned()].into()),
        ];
        for u in &updates {
            let text = format!("{u:?}");
            assert!(!text.contains("hunter2"), "{text}");
        }
        assert!(format!("{:?}", updates[0]).contains("13 bytes"));
        assert!(format!("{:?}", updates[2]).contains("1 lines"));
        let input = ToolCommand::ShellInput {
            session: ShellId(0),
            bytes: secret.as_bytes().to_vec().into(),
        };
        assert!(!format!("{input:?}").contains("hunter2"));
        let add = crate::HistoryOp::Add(secret.to_owned().into());
        assert!(!format!("{add:?}").contains("hunter2"));
    }

    fn target_of(kind: DeviceKind, root: bool) -> Target {
        Target {
            adb: Adb::new(PathBuf::from("adb"), 5137, vec![]),
            serial: "emulator-5554".into(),
            kind,
            root,
            generation: 0,
            progress: Default::default(),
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
