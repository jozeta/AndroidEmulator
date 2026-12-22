//! Frida in the core: installs Frida's device binaries for a Research
//! device through the component pipeline, pushes them to the device and
//! verifies them, runs our `frida-server` (`aemu-fs`) on a random loopback
//! port with a random token, checks its health, and stops it on every way
//! out (the window closing, the device stopping or exiting, quit).
//!
//! Device work goes through `aemu-frida`'s fixed scripts (values as
//! positional arguments). The folders under [`aemu_frida::DEVICE_ROOT`]
//! are made root's own (0700) before and after every push and checked each
//! time, so a shell-user process can't swap `run/` under our scripts.
//!
//! The server token is a secret: it is held only in [`ServerPlan`] (which
//! prints `[token]` and is wiped on drop), reaches the device on the start
//! script's stdin (never in adb's command line), and leaves the core only in
//! the user's explicit "Copy server access" (`Event::CopySecret`, a
//! [`SecretText`] the app puts on the clipboard only), which is never shown
//! or logged. Errors and events carry our own text, never script output.

mod inspect;
mod output;
mod runs;

pub use inspect::{
    CLASS_BATCH, ClassListing, ConsentFacts, Inspect, InspectUpdate, LiveClass, LiveOverload,
    MAX_CLASS_NAMES, MAX_CLASSES_WITH_METHODS, MAX_METHODS_PER_CLASS, MAX_METHODS_TOTAL,
    MAX_WATCHED, OLDER_CALLS_REMOVED, TO_STRING_NOTE, WATCH_CALL_BYTES, WATCH_CALLS_KEPT,
    WATCH_CALLS_PER_SECOND, WATCH_DEVICE_BYTES, WatchCall, WatchMeta, WatchOutcome, WatchValue,
    consent_text, default_class_prefix,
};
pub use inspect::{
    CertSummary, KEYSTORE_LIMIT, KEYSTORE_WATCH_LIMIT, KeyEntry, KeyUse, KeystoreRead, MAX_ALIASES,
    MAX_KEY_USES, UNKNOWN_ALIAS, keys_markdown,
};
pub use inspect::{
    DUMP_HOOKS, DUMP_OUTSIDE, DUMP_OVER_RUN, DUMP_STACK_FRAMES, DUMP_TOO_BIG, DumpMeta, DumpRow,
    DumpSource, DumpState, MAX_DUMP_BYTES_PER_RUN, MAX_DUMPS_PER_RUN, is_memory_dump_path,
    memory_dump_path, pullable_path,
};
pub(crate) use inspect::{
    DUMP_HOST_PREFIX, class_listing, dump_meta, dumps, keystore, memory_hits, watch_calls,
};
pub use inspect::{
    EXCERPT_AFTER, EXCERPT_BEFORE, MAX_REGEX_BYTES, MEM_HITS_MAX, MEM_LIMIT, MEM_RANGE_MAX,
    MEM_TOTAL_MAX, MIN_PREFIX_BYTES, MemHit, MemPattern, MemorySearch, REGEX_SIZE_LIMIT,
    is_app_process, uid_of_user,
};
pub use output::{
    OUTPUT_SAVE_FAILED, OutputFilter, SAVED_OUTPUT, output_clock, output_kind_word,
    output_line_text, output_matches, output_text,
};

pub(crate) use runs::run_output;
pub use runs::{
    COULDNT_START as RUN_COULDNT_START, HOST_LINES_PER_SECOND, MAX_OUTPUT_LINES,
    MAX_RUNS_PER_DEVICE, OutputLine, RunKind, RunState, RunUpdate, RunView, SCRIPT_FAILED,
};

use crate::state::{SharedCore, uerr};
use crate::tools::Target;
use crate::{Event, devices};
use aemu_avd::{Avd, DeviceKind};
use aemu_frida::{
    InstalledFile, RunId, SERVER_ENDED, ServerHealth, ServerPlan, ServerToken, StartFailure,
    StopOutcome, install_check_args, parse_health, parse_install_check, parse_listening_ports,
    parse_run_list, parse_secure, parse_start, parse_stop, run_list_args, run_stop_args,
    secure_args, server_health_args, server_start_args, server_start_stdin, server_stop_args,
    start_failure, version_dir,
};
use aemu_sdk::{
    ComponentEvent, FridaAbi, FridaTool, SdkError, UserError, frida_package_path, is_frida_path,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Why a Play Store device can't use Frida.
pub const FRIDA_NEEDS_ROOT: &str = "Frida needs root. Use a Research device.";
/// Why a device of another ABI can't (`{abi}` is replaced by the ABI).
pub const FRIDA_NO_BUILD: &str = "Frida has no Android build for {abi}.";
/// How long quit (all devices together) and a window or device stop wait
/// for our servers and runs to stop.
pub(crate) const FRIDA_OFF_LIMIT: Duration = Duration::from_secs(3);

/// Starts tried (each on a new random port) before giving up.
const START_ATTEMPTS: usize = 3;
/// A stop script's time (it waits up to 3 s before `kill -9`).
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// The other scripts' time (`install_check` hashes up to 256 MiB).
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(60);
/// Health checks after a start until the server listens.
const HEALTH_TRIES: usize = 10;
const HEALTH_GAP: Duration = Duration::from_millis(300);
/// The server's ports: below Linux's ephemeral range (32768 and up), where
/// the device's own outgoing connections take theirs.
const PORT_MIN: u16 = 20000;
const PORT_MAX: u16 = 32767;
/// Pushes of one binary before a wrong hash is an error.
const PUSH_ATTEMPTS: usize = 2;
/// Most bytes of script output kept (the health check prints `/proc/net/tcp`).
const MAX_SCRIPT_OUTPUT: usize = 1024 * 1024;
/// Both device binaries.
const TOOLS: [FridaTool; 2] = [FridaTool::Server, FridaTool::Inject];

/// What the UI asks of Frida (no secrets inside).
#[derive(Debug, Clone)]
pub enum FridaCommand {
    /// Installs Frida's server and inject binaries for the device's ABI on
    /// this computer (the license must be accepted first).
    Install {
        device: String,
    },
    /// The user clicked "Accept and download" on Frida's license: records
    /// that acceptance (the component list is loaded first when needed),
    /// then installs as [`FridaCommand::Install`] does. Sent only from that
    /// click; the license is never accepted any other way.
    AcceptAndInstall {
        device: String,
    },
    StartServer(String),
    StopServer(String),
    CheckServer(String),
    /// Puts the `adb forward` line and the server's `--token` on the
    /// clipboard (the user's explicit "Use with my tools").
    CopyServerAccess(String),
    /// "Unpin and restart": a [`FridaCommand::Bypass`] that adds
    /// [`BypassPart::Unpin`](aemu_frida::BypassPart::Unpin) to the app's
    /// bypass run (a failure comes as `ToolUpdate::UnpinFailed`).
    Unpin {
        device: String,
        package: String,
    },
    /// Restarts `package` with the union of `parts` and the parts of its
    /// active bypass run (refused while a script runs in it; Research
    /// devices only).
    Bypass {
        device: String,
        package: String,
        parts: Vec<aemu_frida::BypassPart>,
    },
    Trace {
        device: String,
        package: String,
        presets: Vec<aemu_frida::Preset>,
        spawn: bool,
    },
    StopRun {
        device: String,
        run: RunId,
    },
    /// Runs the user's saved script `script` in `package` as root, after
    /// the user's consent to its text (decision 4): `sha256` is the hash
    /// of the text the consent dialog showed, and the run is refused when
    /// the saved file no longer has it. With `spawn` the app is
    /// force-stopped and spawned; otherwise Frida attaches to its running
    /// process. `also`: bypass parts packed in before the script. Never
    /// replaces another run of the app (Research devices only).
    RunScript {
        device: String,
        package: String,
        script: String,
        sha256: String,
        spawn: bool,
        also: Vec<aemu_frida::BypassPart>,
    },
    /// "List classes" (D8.1): a short attach-only run in `package` that
    /// lists its loaded classes under `prefix` (the package by default,
    /// [`default_class_prefix`]; empty for every class) and their
    /// overloads; the listing is pulled with `CoreHandle::class_listing`
    /// after `RunUpdate::Inspect(InspectUpdate::Classes)`. Research devices
    /// only.
    ListClasses {
        device: String,
        package: String,
        prefix: String,
    },
    /// "Watch" (D8.3), after the user's consent (`consent_text`, every
    /// run): a long run in `package` that hooks `methods` (overload keys
    /// from a class listing, at most [`MAX_WATCHED`]), spawned or attached,
    /// with a backtrace per call when `backtraces`, `toString()` of other
    /// objects only when `to_string` ([`TO_STRING_NOTE`]), and the bypass
    /// parts `also`. Calls are pulled with `CoreHandle::watch_calls` after
    /// `RunUpdate::Inspect(InspectUpdate::Watched)`; they are kept in memory
    /// only. Research devices only.
    Watch {
        device: String,
        package: String,
        methods: Vec<String>,
        spawn: bool,
        backtraces: bool,
        to_string: bool,
        also: Vec<aemu_frida::BypassPart>,
    },
    /// "Record loaded code" (D6.1), after the user's consent
    /// (`consent_text`, every run): a long run in `package`, spawned
    /// (`spawn`, the default) or attached, with the bypass parts `also`,
    /// that copies every DEX the app loads to this computer. The list is
    /// pulled with `CoreHandle::dumps` after
    /// `RunUpdate::Inspect(InspectUpdate::Dumped)`; it is kept in memory
    /// only. Research devices only.
    DexDump {
        device: String,
        package: String,
        spawn: bool,
        also: Vec<aemu_frida::BypassPart>,
    },
    /// "Search memory…" (D9.3), after the user's consent (`consent_text`
    /// with the process and pid, every run): a short attach-only run in
    /// exactly process `pid`, once the device confirmed it still runs
    /// `process` and is an app's (Research devices only). The result is
    /// pulled with `CoreHandle::memory_hits` after
    /// `RunUpdate::Inspect(InspectUpdate::Memory)`; it is kept in memory
    /// only. `Debug` shows the pattern's lengths only.
    SearchMemory {
        device: String,
        pid: u32,
        process: String,
        pattern: MemPattern,
    },
    /// "Read keys" (D11.1), after the user's consent (`consent_text`, every
    /// run): a short run in `package` (attached to its one running process,
    /// or spawned when it isn't running) that lists its AndroidKeyStore
    /// entries; with `watch_use` it stays alive and says which keys the app
    /// uses (D11.3). The result is pulled with `CoreHandle::keystore` after
    /// `RunUpdate::Inspect(InspectUpdate::Keystore)`; it is kept in memory
    /// only. Research devices only.
    ReadKeystore {
        device: String,
        package: String,
        watch_use: bool,
    },
    /// "Save as text…" of run `run`'s Output panel: its kept output lines
    /// that pass `filter`, as plain text, to `dest` (the OS save dialog's
    /// choice). Answered with `Event::Saved` ([`SAVED_OUTPUT`]) or
    /// `Event::Error` ([`OUTPUT_SAVE_FAILED`]).
    SaveOutput {
        device: String,
        run: RunId,
        filter: OutputFilter,
        dest: std::path::PathBuf,
    },
}

impl FridaCommand {
    fn device(&self) -> &str {
        match self {
            FridaCommand::Install { device }
            | FridaCommand::AcceptAndInstall { device }
            | FridaCommand::Unpin { device, .. }
            | FridaCommand::Bypass { device, .. }
            | FridaCommand::RunScript { device, .. }
            | FridaCommand::Trace { device, .. }
            | FridaCommand::StopRun { device, .. }
            | FridaCommand::ListClasses { device, .. }
            | FridaCommand::Watch { device, .. }
            | FridaCommand::DexDump { device, .. }
            | FridaCommand::SearchMemory { device, .. }
            | FridaCommand::ReadKeystore { device, .. }
            | FridaCommand::SaveOutput { device, .. } => device,
            FridaCommand::StartServer(d)
            | FridaCommand::StopServer(d)
            | FridaCommand::CheckServer(d)
            | FridaCommand::CopyServerAccess(d) => d,
        }
    }
}

/// Frida on one device, as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FridaView {
    /// The device's ABI, or why Frida can't be used on it.
    pub support: Result<FridaAbi, String>,
    /// The Frida version installed on this computer for the device's ABI
    /// (both binaries), if any.
    pub installed: Option<String>,
    /// Both binaries were put on the device and verified in this run.
    pub on_device: bool,
    pub server: ServerHealth,
    pub runs: Vec<RunView>,
}

/// Frida's state in the core, per device.
#[derive(Default)]
pub(crate) struct Frida {
    devices: Mutex<HashMap<String, DeviceFrida>>,
    /// One server operation at a time per device.
    ops: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Quit has begun: no new server or run.
    closing: AtomicBool,
    /// Run ids handed out in this app run (added to a random start, see
    /// `runs::new_run_id`).
    next_run: AtomicU64,
    /// This app run's random first run id.
    run_base: std::sync::OnceLock<u64>,
    /// Each device's runs in this app run, oldest first (what they ran on
    /// which app, never their output), at most [`MAX_SESSION_RUNS`]: a
    /// workspace's "Update scripts from current" makes its Frida plan
    /// from them.
    session: Mutex<HashMap<String, Vec<(String, RunKind)>>>,
}

/// The most runs per device [`Frida::session_runs`] keeps.
const MAX_SESSION_RUNS: usize = 256;

impl Frida {
    /// Notes a run of `package` on `device` in this app run (the oldest
    /// goes past [`MAX_SESSION_RUNS`]).
    pub(crate) fn note_run(&self, device: &str, package: &str, kind: RunKind) {
        let mut session = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let runs = session.entry(device.to_owned()).or_default();
        if runs.len() >= MAX_SESSION_RUNS {
            runs.remove(0);
        }
        runs.push((package.to_owned(), kind));
    }

    /// `device`'s runs in this app run, oldest first: the app and what ran.
    pub(crate) fn session_runs(&self, device: &str) -> Vec<(String, RunKind)> {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(device)
            .cloned()
            .unwrap_or_default()
    }

    fn devices(&self) -> MutexGuard<'_, HashMap<String, DeviceFrida>> {
        self.devices.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn op_lock(&self, device: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut ops = self.ops.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(ops.entry(device.to_owned()).or_default())
    }
}

struct DeviceFrida {
    /// Our server as started in this run (its token is wiped on drop).
    server: Option<Server>,
    health: ServerHealth,
    /// Binaries verified on the device in this run.
    verified: HashSet<FridaTool>,
    /// Active runs, and the last few ended ones.
    runs: Vec<runs::RunEntry>,
    /// What an earlier run left on the device is still to be cleaned up.
    cleanup_due: bool,
    /// Changes when what runs on the device must end (the window closed,
    /// the device stops or restarts, quit): a start of an older generation
    /// records nothing and stops the server it made. A new entry (device
    /// up) has a new one, and a removed entry (device gone) has none.
    generation: u64,
    /// Starts of this generation in flight (recorded before their first
    /// adb call).
    starting: u32,
    /// The last class listing of each app (D8.1), oldest first: memory
    /// only, gone with the window, the device and quit.
    classes: Vec<(String, inspect::ClassListing)>,
    /// Watch runs' calls (D8.5): memory only, gone with their run, the
    /// window, the device and quit (§8.1).
    watch: inspect::WatchStore,
    /// DEX dump runs' lists and their copies on this computer (D6.4):
    /// memory only, gone with their run, the window, the device and quit.
    dumps: inspect::DumpStore,
    /// Memory searches' hits (D9.4): memory only, gone with their run, the
    /// window, the device and quit (§8.2).
    memory: inspect::MemStore,
    /// Keystore reads' results (D11.4): memory only, gone with their run,
    /// the window, the device and quit (§10).
    keystore: inspect::KeystoreStore,
}

impl Default for DeviceFrida {
    fn default() -> Self {
        DeviceFrida {
            server: None,
            health: ServerHealth::Stopped,
            verified: HashSet::new(),
            runs: Vec::new(),
            cleanup_due: false,
            generation: crate::state::next_epoch(),
            starting: 0,
            classes: Vec::new(),
            watch: inspect::WatchStore::default(),
            dumps: inspect::DumpStore::default(),
            memory: inspect::MemStore::default(),
            keystore: inspect::KeystoreStore::default(),
        }
    }
}

impl DeviceFrida {
    fn active(&self) -> bool {
        self.server.is_some() || self.runs.iter().any(runs::RunEntry::active) || self.starting > 0
    }

    /// Ends this generation: starts in flight are cancelled.
    fn cancel(&mut self) -> u64 {
        self.generation = crate::state::next_epoch();
        self.starting = 0;
        self.generation
    }
}

/// Text for the clipboard that must never be shown or logged (a server
/// token): `Debug` and `Display` print `[secret]`, the text is wiped on
/// drop and only [`SecretText::expose`] reads it.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(String);

impl SecretText {
    pub fn new(text: String) -> SecretText {
        SecretText(text)
    }

    /// The text itself, for the clipboard only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[secret]")
    }
}

impl std::fmt::Display for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[secret]")
    }
}

/// The note the app shows after "Copy server access".
pub const SERVER_ACCESS_COPIED: &str = "Server access copied";

struct Server {
    plan: ServerPlan,
    serial: String,
}

/// Frida's binaries for one ABI on this computer.
struct Installed {
    version: String,
    files: HashMap<FridaTool, PathBuf>,
}

/// Runs a Frida command in the background; it ends with `Event::Frida`,
/// and a failure also as the device's `ToolUpdate::Failed` (an Unpin's as
/// `ToolUpdate::UnpinFailed`, naming its app).
pub(crate) fn handle(core: &SharedCore, cmd: FridaCommand) {
    let c = core.clone();
    tokio::spawn(async move {
        let device = cmd.device().to_owned();
        let result = match cmd {
            FridaCommand::Install { device } => install(&c, &device, false).await,
            FridaCommand::AcceptAndInstall { device } => install(&c, &device, true).await,
            FridaCommand::StartServer(d) => start_server(&c, &d).await,
            FridaCommand::StopServer(d) => stop_server(&c, &d).await,
            FridaCommand::CheckServer(d) => check_server(&c, &d).await,
            FridaCommand::CopyServerAccess(d) => copy_access(&c, &d),
            FridaCommand::Unpin { device, package } => {
                if let Err(error) = runs::unpin(&c, &device, package.clone()).await {
                    tracing::warn!(device, title = %error.title, details = %error.details, "unpin failed");
                    c.emit(Event::Tool {
                        id: device.clone(),
                        update: crate::ToolUpdate::UnpinFailed { package, error },
                        credit: crate::Credit::default(),
                    });
                }
                Ok(())
            }
            FridaCommand::Bypass {
                device,
                package,
                parts,
            } => runs::bypass(&c, &device, package, parts).await.map(|_| ()),
            FridaCommand::StopRun { device, run } => runs::stop_run(&c, &device, run),
            FridaCommand::ListClasses {
                device,
                package,
                prefix,
            } => inspect::list_classes(&c, &device, package, prefix)
                .await
                .map(|_| ()),
            FridaCommand::Watch {
                device,
                package,
                methods,
                spawn,
                backtraces,
                to_string,
                also,
            } => {
                let req = inspect::WatchRequest {
                    package,
                    methods,
                    spawn,
                    backtraces,
                    to_string,
                    also,
                };
                inspect::watch(&c, &device, req).await.map(|_| ())
            }
            FridaCommand::DexDump {
                device,
                package,
                spawn,
                also,
            } => inspect::dexdump(&c, &device, package, spawn, also)
                .await
                .map(|_| ()),
            FridaCommand::SearchMemory {
                device,
                pid,
                process,
                pattern,
            } => inspect::search_memory(&c, &device, pid, process, pattern)
                .await
                .map(|_| ()),
            FridaCommand::ReadKeystore {
                device,
                package,
                watch_use,
            } => inspect::read_keystore(&c, &device, package, watch_use)
                .await
                .map(|_| ()),
            FridaCommand::SaveOutput {
                device,
                run,
                filter,
                dest,
            } => {
                save_output(&c, &device, run, filter, dest).await;
                return;
            }
            FridaCommand::Trace {
                device,
                package,
                presets,
                spawn,
            } => runs::trace(&c, &device, package, presets, spawn)
                .await
                .map(|_| ()),
            FridaCommand::RunScript {
                device,
                package,
                script,
                sha256,
                spawn,
                also,
            } => runs::run_script(
                &c,
                &device,
                package,
                runs::ScriptRequest {
                    name: script,
                    sha256,
                    spawn,
                    also,
                },
            )
            .await
            .map(|_| ()),
        };
        if let Err(e) = result {
            c.device_error(&device, e);
        }
        emit_view(&c, &device).await;
    });
}

/// Writes run `run`'s kept output (the lines that pass `filter`) to
/// `dest` on a blocking worker; says where, or why not.
async fn save_output(
    c: &SharedCore,
    device: &str,
    run: RunId,
    filter: OutputFilter,
    dest: std::path::PathBuf,
) {
    let text = output_text(&run_output(c, device, run), &filter.0);
    let done = tokio::task::spawn_blocking(move || output::write_output(&text, &dest))
        .await
        .unwrap_or_else(|_| Err("The save stopped.".to_owned()));
    match done {
        Ok(path) => c.emit(Event::Saved {
            what: SAVED_OUTPUT.into(),
            path,
        }),
        Err(why) => c.emit(Event::Error(uerr(
            OUTPUT_SAVE_FAILED,
            "Check that the folder is writable and has enough space.",
            why,
        ))),
    }
}

/// The device's ABI if Frida can run on it, else the reason.
fn support_of(avd: &Avd) -> Result<FridaAbi, String> {
    if avd.meta.kind == DeviceKind::PlayStore {
        return Err(FRIDA_NEEDS_ROOT.to_owned());
    }
    let abi = avd.abi();
    FridaAbi::from_device_abi(&abi).ok_or_else(|| FRIDA_NO_BUILD.replace("{abi}", &shown_abi(&abi)))
}

/// An ABI from the device's config, safe to show.
fn shown_abi(abi: &str) -> String {
    let clean: String = abi
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    if clean.is_empty() {
        "this device's ABI".to_owned()
    } else {
        clean
    }
}

fn supported(core: &SharedCore, device: &str) -> Result<FridaAbi, UserError> {
    let avd = devices::find_avd(core, device)?;
    support_of(&avd).map_err(|why| uerr("Frida isn't available on this device", why, ""))
}

/// A Frida version as the device scripts take it: digits and dots.
fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 32
        && !v.starts_with('.')
        && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Both binaries for `abi` as installed on this computer, of one version.
async fn installed(core: &SharedCore, abi: FridaAbi) -> Option<Installed> {
    let list = core.components.read().await.installed();
    let mut version: Option<String> = None;
    let mut files = HashMap::new();
    for tool in TOOLS {
        let path = frida_package_path(tool, abi);
        let c = list.iter().find(|c| c.path == path)?;
        let v = c.revision.to_string();
        if version.as_ref().is_some_and(|have| *have != v) || !valid_version(&v) {
            return None;
        }
        version = Some(v);
        files.insert(tool, c.dir.join(tool.file_name()));
    }
    Some(Installed {
        version: version?,
        files,
    })
}

fn not_installed() -> UserError {
    uerr(
        "Frida isn't installed",
        "Install Frida for this device first.",
        "",
    )
}

/// The view of Frida on `device` now.
async fn view(core: &SharedCore, device: &str) -> FridaView {
    let support = devices::find_avd(core, device)
        .map_err(|e| e.title)
        .and_then(|a| support_of(&a));
    let installed = match &support {
        Ok(abi) => installed(core, *abi).await.map(|i| i.version),
        Err(_) => None,
    };
    let (on_device, server, runs) = match core.frida.devices().get(device) {
        Some(d) => (
            TOOLS.iter().all(|t| d.verified.contains(t)),
            d.health.clone(),
            d.runs.iter().map(|r| r.view.clone()).collect(),
        ),
        None => (false, ServerHealth::Stopped, Vec::new()),
    };
    FridaView {
        support,
        installed,
        on_device,
        server,
        runs,
    }
}

pub(crate) async fn emit_view(core: &SharedCore, device: &str) {
    let view = view(core, device).await;
    core.emit(Event::Frida {
        device: device.to_owned(),
        view,
    });
}

/// Installs both binaries for the device's ABI through the component
/// pipeline (its progress and failures arrive as `ComponentProgress`).
/// Each package ends once, whatever happens (installed, failed or refused
/// as already installing), so the window waits for one job: an install that
/// can't begin (Frida not offered, the license not recorded or not
/// accepted) is one `Failed` with the same error for each package, and
/// nothing is downloaded. `accept`: the user accepted Frida's license with
/// this click; it is recorded (through the components' license store) once
/// the component list knows it, before the check.
async fn install(core: &SharedCore, device: &str, accept: bool) -> Result<(), UserError> {
    let abi = supported(core, device)?;
    let paths: Vec<String> = TOOLS.iter().map(|t| frida_package_path(*t, abi)).collect();
    let began = can_install(core, &paths, accept).await;
    for path in paths {
        let ended = match &began {
            Ok(()) => crate::components::install(core, path.clone()),
            Err(e) => Err(e.clone()),
        };
        if let Err(error) = ended {
            core.emit(Event::ComponentProgress(ComponentEvent::Failed {
                path,
                error,
            }));
        }
    }
    Ok(())
}

/// Whether the install can begin (Frida offered, its license recorded with
/// `accept` and accepted), or why not.
async fn can_install(core: &SharedCore, paths: &[String], accept: bool) -> Result<(), UserError> {
    let known = |m: &aemu_sdk::ComponentManager| {
        let offered = m.available(aemu_sdk::Channel::Canary);
        paths.iter().all(|p| offered.iter().any(|o| o.path == *p))
    };
    if !known(&*core.components.read().await) {
        crate::components::refresh(core.clone()).await;
    }
    if accept {
        crate::components::accept_license(core.clone(), aemu_sdk::FRIDA_LICENSE_ID.to_owned())
            .await?;
    }
    let pending = {
        let m = core.components.read().await;
        if !known(&m) {
            return Err(uerr(
                "Frida isn't offered for this device",
                "Refresh the component list and try again.",
                "",
            ));
        }
        paths.iter().find_map(|p| {
            m.required_licenses(p)
                .first()
                .map(|l| (p.clone(), l.id.clone()))
        })
    };
    match pending {
        Some((path, id)) => Err(UserError::for_component(
            &SdkError::LicenseNotAccepted { id },
            &path,
        )),
        None => Ok(()),
    }
}

fn adb_failed(title: &str, e: aemu_adb::AdbError) -> UserError {
    uerr(
        title,
        "Check that the device still runs, then try again.",
        e.to_string(),
    )
}

/// Runs one of our device scripts and returns its output (stdout and
/// stderr, bounded), whatever its exit code: the parsers judge it. `stdin`
/// is written as the first line of the script's stdin.
async fn script(
    t: &Target,
    args: &[String],
    stdin: Option<&str>,
    limit: Duration,
) -> Result<String, UserError> {
    const TITLE: &str = "Couldn't reach the device";
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut s = t
        .adb
        .shell_lines(&t.serial, &argv, stdin.is_some())
        .await
        .map_err(|e| adb_failed(TITLE, e))?;
    if let Some(line) = stdin
        && let Err(e) = s.send_line(line).await
    {
        s.kill().await;
        return Err(adb_failed(TITLE, e));
    }
    let read = async {
        let mut out = String::new();
        while let Some(l) = s.next_line().await {
            if out.len() + l.len() < MAX_SCRIPT_OUTPUT {
                out.push_str(&l);
                out.push('\n');
            }
        }
        out
    };
    let result = tokio::time::timeout(limit, read).await;
    match result {
        Ok(out) => Ok(out),
        Err(_) => {
            s.kill().await;
            Err(uerr(
                TITLE,
                "Try again.",
                "the device didn't answer in time",
            ))
        }
    }
}

/// The SHA-256 of a host file, on a blocking worker.
async fn host_sha256(path: PathBuf) -> Result<String, UserError> {
    let digest = tokio::task::spawn_blocking(move || -> std::io::Result<String> {
        use std::io::Read;
        let mut file = std::fs::File::open(&path)?;
        let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        let mut buf = vec![0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > aemu_sdk::MAX_FRIDA_BINARY {
                return Err(std::io::Error::other("larger than a Frida binary can be"));
            }
            ctx.update(buf.get(..n).unwrap_or_default());
        }
        Ok(ctx
            .finish()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    })
    .await;
    match digest {
        Ok(Ok(d)) => Ok(d),
        Ok(Err(e)) => Err(uerr(
            "Couldn't read Frida's binary",
            "Install Frida again.",
            e.to_string(),
        )),
        Err(e) => Err(uerr(
            "Couldn't read Frida's binary",
            "Try again.",
            e.to_string(),
        )),
    }
}

/// Makes Frida's folders (and binaries) root's own, and checks it.
async fn secure(t: &Target, version: &str) -> Result<(), UserError> {
    let out = script(t, &secure_args(version), None, SCRIPT_TIMEOUT).await?;
    parse_secure(&out).map_err(|why| {
        uerr(
            "Frida's folder on the device isn't safe to use",
            "Restart the device and try again.",
            why,
        )
    })
}

/// The device's copy of one binary: its SHA-256, or `None` if missing.
async fn device_sha256(
    t: &Target,
    version: &str,
    tool: FridaTool,
) -> Result<Option<String>, UserError> {
    let out = script(t, &install_check_args(version, tool), None, SCRIPT_TIMEOUT).await?;
    match parse_install_check(&out) {
        Some(InstalledFile::Missing) => Ok(None),
        Some(InstalledFile::Sha256(s)) => Ok(Some(s)),
        None => Err(uerr(
            "Couldn't check Frida on the device",
            "Restart the device and try again.",
            "the check printed something unexpected",
        )),
    }
}

/// Puts `tool` on the device (as root's 0700 file under its version's
/// folder) unless the copy there has the host file's SHA-256, and checks
/// it after every push; pushed once more on a wrong hash.
async fn ensure_tool(
    core: &SharedCore,
    device: &str,
    t: &Target,
    inst: &Installed,
    tool: FridaTool,
) -> Result<String, UserError> {
    let local = inst.files.get(&tool).cloned().ok_or_else(not_installed)?;
    let want = host_sha256(local.clone()).await?;
    let dir = version_dir(&inst.version);
    secure(t, &inst.version).await?;
    let mut pushes = 0;
    while device_sha256(t, &inst.version, tool).await?.as_deref() != Some(want.as_str()) {
        if pushes == PUSH_ATTEMPTS {
            return Err(uerr(
                "Frida's binary on the device doesn't match",
                "Try again. If it keeps happening, restart the device.",
                format!("{} differs from this computer's copy", tool.file_name()),
            ));
        }
        t.adb
            .push(&t.serial, &local, &dir)
            .await
            .map_err(|e| adb_failed("Couldn't copy Frida to the device", e))?;
        pushes += 1;
        secure(t, &inst.version).await?;
    }
    if let Some(d) = core.frida.devices().get_mut(device) {
        d.verified.insert(tool);
    }
    Ok(format!("{dir}/{}", tool.file_name()))
}

/// Makes sure `tool` is on the Research device `device` and verified;
/// returns its path there.
pub(crate) async fn ensure_on_device(
    core: &SharedCore,
    device: &str,
    tool: FridaTool,
) -> Result<String, UserError> {
    let abi = supported(core, device)?;
    let inst = installed(core, abi).await.ok_or_else(not_installed)?;
    let t = crate::tools::target(core, device).await?;
    t.require_root()?;
    core.frida.devices().entry(device.to_owned()).or_default();
    ensure_tool(core, device, &t, &inst, tool).await
}

/// A random port in our range that nothing listens on and wasn't tried.
fn pick_port(avoid: &[u16]) -> Result<u16, UserError> {
    let span = u32::from(PORT_MAX - PORT_MIN) + 1;
    for _ in 0..64 {
        let mut b = [0u8; 4];
        aws_lc_rs::rand::fill(&mut b).map_err(|_| random_failed())?;
        let offset = u32::from_le_bytes(b) % span;
        let port = PORT_MIN.saturating_add(u16::try_from(offset).unwrap_or(0));
        if !avoid.contains(&port) {
            return Ok(port);
        }
    }
    Err(uerr(
        "Couldn't find a free port for Frida",
        "Try again.",
        "",
    ))
}

fn random_failed() -> UserError {
    uerr(
        "Couldn't start the Frida server",
        "Try again.",
        "the random number generator failed",
    )
}

async fn health(t: &Target, version: &str, port: u16) -> ServerHealth {
    match script(t, &server_health_args(version), None, SCRIPT_TIMEOUT).await {
        Ok(out) => parse_health(&out, Some(port)),
        Err(_) => ServerHealth::Unhealthy("The health check failed".to_owned()),
    }
}

/// Health checks after a start, until the server listens or has ended.
async fn wait_healthy(t: &Target, version: &str, port: u16) -> ServerHealth {
    let mut last = ServerHealth::Stopped;
    for n in 0..HEALTH_TRIES {
        if n > 0 {
            tokio::time::sleep(HEALTH_GAP).await;
        }
        last = health(t, version, port).await;
        match &last {
            ServerHealth::Running { .. } => return last,
            ServerHealth::Unhealthy(why) if why == SERVER_ENDED => return last,
            _ => {}
        }
    }
    last
}

fn set_health(core: &SharedCore, device: &str, health: ServerHealth) {
    if let Some(d) = core.frida.devices().get_mut(device) {
        d.health = health;
    }
}

/// Forgets our server on `device` (its token is wiped).
fn forget_server(core: &SharedCore, device: &str) {
    if let Some(d) = core.frida.devices().get_mut(device) {
        d.server = None;
        d.health = ServerHealth::Stopped;
    }
}

/// Stops our server (any version) on the device.
async fn stop_on_device(t: &Target) -> Result<StopOutcome, UserError> {
    let out = script(t, &server_stop_args(), None, STOP_TIMEOUT).await?;
    parse_stop(&out).ok_or_else(|| {
        uerr(
            "Couldn't stop the Frida server",
            "Try again, or restart the device.",
            "the stop command printed something unexpected",
        )
    })
}

/// Whether the start of generation `generation` on `device` was cancelled
/// (quit, or the device's generation ended or its entry went).
fn cancelled(core: &SharedCore, device: &str, generation: u64) -> bool {
    core.frida.closing.load(Ordering::SeqCst)
        || core
            .frida
            .devices()
            .get(device)
            .is_none_or(|d| d.generation != generation)
}

/// Stops our server on the device, and says so in the log when it couldn't
/// (the token is then forgotten while that server may still run).
async fn stop_logged(t: &Target, device: &str) {
    if let Err(e) = stop_on_device(t).await {
        tracing::info!(device, details = %e.details, "the Frida server didn't stop");
    }
}

async fn start_server(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let abi = supported(core, device)?;
    // Recorded before the first adb call, so every way out sees the start.
    let generation = {
        let mut devices = core.frida.devices();
        let d = devices.entry(device.to_owned()).or_default();
        d.starting += 1;
        d.generation
    };
    let result = start_in(core, device, abi, generation).await;
    if let Some(d) = core.frida.devices().get_mut(device)
        && d.generation == generation
    {
        d.starting = d.starting.saturating_sub(1);
    }
    result
}

async fn start_in(
    core: &SharedCore,
    device: &str,
    abi: FridaAbi,
    generation: u64,
) -> Result<(), UserError> {
    let lock = core.frida.op_lock(device);
    let _one = lock.lock().await;
    if cancelled(core, device, generation) {
        return Ok(());
    }
    let inst = installed(core, abi).await.ok_or_else(not_installed)?;
    let t = crate::tools::target(core, device).await?;
    t.require_root()?;
    cleanup_blocks(core, device, &t).await?;
    let known = core
        .frida
        .devices()
        .get(device)
        .and_then(|d| d.server.as_ref().map(|s| s.plan.port));
    if let Some(port) = known {
        let h = health(&t, &inst.version, port).await;
        if matches!(h, ServerHealth::Running { .. }) {
            set_health(core, device, h);
            return Ok(());
        }
        // Not well: stopped before a new one starts.
        stop_logged(&t, device).await;
        forget_server(core, device);
    }
    for tool in TOOLS {
        ensure_tool(core, device, &t, &inst, tool).await?;
    }
    let mut avoid = match t.adb.proc_net_tcp(&t.serial).await {
        Ok(text) => parse_listening_ports(&text),
        Err(_) => Vec::new(),
    };
    let mut last = String::new();
    for _ in 0..START_ATTEMPTS {
        if cancelled(core, device, generation) {
            return Ok(());
        }
        let port = pick_port(&avoid)?;
        avoid.push(port);
        let plan = ServerPlan {
            port,
            token: ServerToken::new_random().map_err(|_| random_failed())?,
        };
        let out = script(
            &t,
            &server_start_args(&inst.version, &plan),
            Some(server_start_stdin(&plan)),
            core.knobs.frida_start_timeout,
        )
        .await;
        if cancelled(core, device, generation) {
            // The script may have started it, whatever it answered.
            stop_logged(&t, device).await;
            return Ok(());
        }
        let out = match out {
            Ok(out) => out,
            Err(e) => {
                // Timed out or failed after the script was sent: it may
                // have started a server nobody recorded.
                stop_logged(&t, device).await;
                return Err(e);
            }
        };
        if let Err(why) = parse_start(&out) {
            match start_failure(&out) {
                StartFailure::NothingStarted => {}
                StartFailure::OursRunning => {
                    // Our own server, unrecorded (nothing is recorded for
                    // this start): stopped by its pid file, then a fresh
                    // start. The stop script never touches another binary.
                    stop_logged(&t, device).await;
                    last = why;
                    continue;
                }
                StartFailure::Unknown => stop_logged(&t, device).await,
            }
            return Err(uerr("Couldn't start the Frida server", "Try again.", why));
        }
        // Recorded at once (with the check, under the map's lock), so every
        // way out stops it; a start cancelled meanwhile stops it here.
        let recorded = {
            let mut devices = core.frida.devices();
            match devices.get_mut(device) {
                Some(d)
                    if d.generation == generation && !core.frida.closing.load(Ordering::SeqCst) =>
                {
                    d.server = Some(Server {
                        plan,
                        serial: t.serial.clone(),
                    });
                    true
                }
                _ => false,
            }
        };
        if !recorded {
            stop_logged(&t, device).await;
            return Ok(());
        }
        let h = wait_healthy(&t, &inst.version, port).await;
        if cancelled(core, device, generation) {
            // Whoever cancelled forgets it; stopped here too in case their
            // stop came before the server was up.
            stop_logged(&t, device).await;
            return Ok(());
        }
        if matches!(h, ServerHealth::Running { .. }) {
            set_health(core, device, h);
            return Ok(());
        }
        last = match h {
            ServerHealth::Unhealthy(why) => why,
            _ => "it stopped".to_owned(),
        };
        stop_logged(&t, device).await;
        forget_server(core, device);
    }
    Err(uerr(
        "Couldn't start the Frida server",
        "Try again. If it keeps happening, restart the device.",
        format!("{START_ATTEMPTS} attempts on different ports; the last: {last}"),
    ))
}

async fn stop_server(core: &SharedCore, device: &str) -> Result<(), UserError> {
    supported(core, device)?;
    let lock = core.frida.op_lock(device);
    let _one = lock.lock().await;
    let t = match crate::tools::target(core, device).await {
        Ok(t) => t,
        Err(e) => {
            // Not running: nothing of ours runs there either.
            forget_server(core, device);
            return Err(e);
        }
    };
    t.require_root()?;
    let outcome = stop_on_device(&t).await?;
    forget_server(core, device);
    if outcome == StopOutcome::Foreign {
        tracing::info!(
            device,
            "the Frida pid file named another process; left alone"
        );
    }
    Ok(())
}

async fn check_server(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let abi = supported(core, device)?;
    let lock = core.frida.op_lock(device);
    let _one = lock.lock().await;
    let Some(port) = core
        .frida
        .devices()
        .get(device)
        .and_then(|d| d.server.as_ref().map(|s| s.plan.port))
    else {
        set_health(core, device, ServerHealth::Stopped);
        return Ok(());
    };
    let inst = installed(core, abi).await.ok_or_else(not_installed)?;
    let t = crate::tools::target(core, device).await?;
    let h = health(&t, &inst.version, port).await;
    set_health(core, device, h);
    Ok(())
}

/// The forward line and the token for the user's own Frida tools, on the
/// clipboard. The text goes nowhere else (never into the log).
fn copy_access(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let text = {
        let devices = core.frida.devices();
        let server = devices
            .get(device)
            .filter(|d| matches!(d.health, ServerHealth::Running { .. }))
            .and_then(|d| d.server.as_ref())
            .ok_or_else(|| uerr("The Frida server isn't running", "Start it first.", ""))?;
        format!(
            "{} adb -s {} forward tcp:0 tcp:{}\n--token {}",
            aemu_adb::tools_env_line(core.adb_port()),
            server.serial,
            server.plan.port,
            server.plan.token.expose()
        )
    };
    // Only the clipboard gets it: the app never shows it, and its Debug
    // prints `[secret]`.
    core.emit(Event::CopySecret {
        text: SecretText::new(text),
        note: SERVER_ACCESS_COPIED.to_owned(),
    });
    Ok(())
}

/// Whether anything of Frida's runs on `device` in this run.
pub(crate) fn is_active(core: &SharedCore, device: &str) -> bool {
    core.frida
        .devices()
        .get(device)
        .is_some_and(DeviceFrida::active)
}

/// Ends the generation of `device` if anything of Frida's is active there
/// (starts in flight are cancelled: they record nothing and stop what they
/// made) and tells every active run to end with `why`; returns the new
/// generation and the runs to stop on the device.
fn cancel(core: &SharedCore, device: &str, why: &'static str) -> Option<(u64, Vec<RunId>)> {
    let mut devices = core.frida.devices();
    let d = devices.get_mut(device).filter(|d| d.active())?;
    let runs = d
        .runs
        .iter_mut()
        .filter(|r| r.active())
        .map(|r| {
            r.tell(runs::End::Hook(why));
            r.view.run
        })
        .collect();
    Some((d.cancel(), runs))
}

/// Stops our server and `runs` on `device`. It doesn't wait for the
/// operation lock: a start holding it was cancelled first and stops its
/// own server; the stop here covers one already up.
async fn stop_all(core: &SharedCore, device: &str, runs: Vec<RunId>) {
    match crate::tools::target(core, device).await {
        Ok(t) => {
            for run in runs {
                runs::stop_run_on_device(&t, device, run).await;
            }
            stop_logged(&t, device).await;
        }
        Err(e) => tracing::info!(device, details = %e.details, "Frida not stopped on the device"),
    }
}

/// Forgets the server and runs of `device`, if its generation is still
/// `generation` (a device that came up since has a new entry).
fn forget_all(core: &SharedCore, device: &str, generation: u64) {
    if let Some(d) = core.frida.devices().get_mut(device)
        && d.generation == generation
    {
        d.server = None;
        d.health = ServerHealth::Stopped;
        d.runs.clear();
        d.classes.clear();
        d.watch = inspect::WatchStore::default();
        d.dumps = inspect::DumpStore::default();
        d.memory = inspect::MemStore::default();
        d.keystore = inspect::KeystoreStore::default();
    }
}

/// Cancels and stops, bounded by [`FRIDA_OFF_LIMIT`]; what didn't stop in
/// time is forgotten (a cancelled start still stops its own server).
async fn off_after_cancel(core: &SharedCore, device: &str, generation: u64, runs: Vec<RunId>) {
    if tokio::time::timeout(FRIDA_OFF_LIMIT, stop_all(core, device, runs))
        .await
        .is_err()
    {
        tracing::warn!(device, "stopping Frida took too long");
    }
    forget_all(core, device, generation);
    emit_view(core, device).await;
}

/// Everything of Frida's on `device` stops, bounded by [`FRIDA_OFF_LIMIT`]
/// (for a device about to stop or restart).
pub(crate) async fn off_bounded(core: &SharedCore, device: &str) {
    if let Some((generation, runs)) = cancel(core, device, runs::HOOK_DEVICE_STOPPED) {
        off_after_cancel(core, device, generation, runs).await;
    }
}

/// The device's window closed: starts in flight are cancelled now, its
/// server and runs stop in the background.
pub(crate) fn window_closed(core: &SharedCore, device: &str) {
    if let Some((generation, runs)) = cancel(core, device, runs::HOOK_STOPPED) {
        let (c, d) = (core.clone(), device.to_owned());
        tokio::spawn(async move { off_after_cancel(&c, &d, generation, runs).await });
    }
}

/// The device exited or was lost: everything of it is forgotten at once
/// (its processes ended with it; a snapshot that kept them is cleaned up
/// when the device comes up again). A start in flight finds no entry and
/// stops what it made.
pub(crate) fn device_gone(core: &SharedCore, device: &str) {
    let was = core.frida.devices().remove(device);
    if was.is_some_and(|d| d.active() || !d.verified.is_empty()) {
        let (c, d) = (core.clone(), device.to_owned());
        tokio::spawn(async move { emit_view(&c, &d).await });
    }
}

/// Quit: no new server; every start in flight is cancelled and every
/// server and run stops, all devices together within [`FRIDA_OFF_LIMIT`].
/// If the core's runtime ends before a stop got through (devices left
/// running), the next app start's device-up clean-up stops what's left.
pub(crate) async fn quit(core: &SharedCore) {
    core.frida.closing.store(true, Ordering::SeqCst);
    let ids: Vec<String> = core.frida.devices().keys().cloned().collect();
    let offs: Vec<_> = ids
        .iter()
        .filter_map(|id| {
            cancel(core, id, runs::HOOK_STOPPED).map(|(_, runs)| stop_all(core, id, runs))
        })
        .collect();
    if tokio::time::timeout(FRIDA_OFF_LIMIT, futures::future::join_all(offs))
        .await
        .is_err()
    {
        tracing::warn!("stopping Frida took too long");
    }
    core.frida.devices().clear();
}

/// A device came up (start, attach, snapshot load): what this app knew of
/// Frida there no longer holds, and what an earlier run left (a server of
/// ours named by its pid file, runs in `run/`) is stopped and cleared, by
/// whichever comes first: this or a server start.
pub(crate) fn on_device_up(core: &SharedCore, device: &str) {
    core.frida.devices().insert(
        device.to_owned(),
        DeviceFrida {
            cleanup_due: true,
            ..DeviceFrida::default()
        },
    );
    let (c, d) = (core.clone(), device.to_owned());
    tokio::spawn(async move {
        let lock = c.frida.op_lock(&d);
        let _one = lock.lock().await;
        let due = c.frida.devices().get(&d).is_some_and(|f| f.cleanup_due);
        if !due || !worth_cleaning(&c, &d).await {
            return;
        }
        match crate::tools::target(&c, &d).await {
            Ok(t) if t.root => {
                // A failure stays due: the next start tries again or refuses.
                let _ = cleanup_if_due(&c, &d, &t).await;
            }
            Ok(_) => {}
            Err(e) => tracing::info!(device = %d, details = %e.details, "Frida clean-up skipped"),
        }
    });
}

/// Only Research devices, and only when this app has Frida installed for
/// some ABI (otherwise nothing of ours can be on the device).
async fn worth_cleaning(core: &SharedCore, device: &str) -> bool {
    let research =
        devices::find_avd(core, device).is_ok_and(|a| a.meta.kind == DeviceKind::Research);
    if !research {
        return false;
    }
    core.components
        .read()
        .await
        .installed()
        .iter()
        .any(|c| is_frida_path(&c.path))
}

/// The clean-up of [`on_device_up`], if still due (under the operation
/// lock): our stale server is stopped, every run left in `run/` stopped
/// and its files removed. It never stops what this app run started: a
/// server recorded now, or a run id of this app run (ids are unique across
/// app runs). Stays due when the device couldn't be asked; the reason is
/// returned, and starts refuse until it works ([`cleanup_blocks`]).
async fn cleanup_if_due(core: &SharedCore, device: &str, t: &Target) -> Result<(), String> {
    let (due, ours_running) = core
        .frida
        .devices()
        .get(device)
        .map_or((false, false), |d| (d.cleanup_due, d.server.is_some()));
    if !due {
        return Ok(());
    }
    if !ours_running && let Err(e) = stop_on_device(t).await {
        tracing::info!(device, details = %e.details, "stale Frida server not stopped");
        return Err(format!("the old server didn't stop ({})", e.details));
    }
    match script(t, &run_list_args(), None, SCRIPT_TIMEOUT).await {
        Ok(out) => match parse_run_list(&out) {
            Some(runs) => {
                for run in runs.into_iter().filter(|r| !runs::is_own_run(core, *r)) {
                    if let Err(e) = script(t, &run_stop_args(run), None, STOP_TIMEOUT).await {
                        tracing::info!(device, details = %e.details, "stale Frida run not stopped");
                    }
                }
            }
            None => {
                tracing::info!(device, "the Frida run list printed something unexpected");
                return Err("the list of old runs couldn't be read".to_owned());
            }
        },
        Err(e) => {
            tracing::info!(device, details = %e.details, "stale Frida runs not listed");
            return Err(format!("the old runs couldn't be listed ({})", e.details));
        }
    }
    // DEX dump folders an earlier run left in apps' caches (D6.3); a
    // failure only logs, the next device-up tries again.
    inspect::sweep_dumps(t, device).await;
    if let Some(d) = core.frida.devices().get_mut(device) {
        d.cleanup_due = false;
    }
    Ok(())
}

/// Runs the clean-up if due; a start goes on only once it has worked.
async fn cleanup_blocks(core: &SharedCore, device: &str, t: &Target) -> Result<(), UserError> {
    cleanup_if_due(core, device, t).await.map_err(|why| {
        uerr(
            "Couldn't clear an earlier Frida session on this device",
            "Try again, or restart the device.",
            why,
        )
    })
}
