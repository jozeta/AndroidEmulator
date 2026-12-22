//! The exported activity sweep (M7 F16, spec D16.1): each of an app's
//! exported activities started in turn through the launcher's checked
//! command, the app stopped between them, a screenshot after a short settle,
//! and a crash attributed to the launch by `logevents`' crash markers for
//! the package's pid.
//!
//! Per activity: `am force-stop <pkg>`, then `StartActivity` through
//! [`crate::launch_argv`] (only an activity the cached report lists as
//! exported; as the shell user through `su 2000` on Research devices,
//! refused, never root, when it can't switch; [`crate::LAUNCH_TIMEOUT`]),
//! a [`SWEEP_SETTLE`] wait, one `getScreenshot` over gRPC, and one
//! `logcat -b crash,system -d -v threadtime -T '<device time at launch>'`
//! (never clearing a buffer): the pids the package was started with come
//! from `system_server`'s verified `Start proc` lines, and a crash counts
//! when `logevents` opens a crash group at one of those pids
//! ([`crash_in`]).
//!
//! The core sends each screenshot once and keeps none; the sheet lives in
//! the app's memory only. Stop ends a sweep at any time, and so do the
//! device's stop, the window's close and quit. Nothing here is logged, and
//! `Debug` shows lengths only.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aemu_adb::{Adb, LogLine, sanitize_line, valid_package_name};
use aemu_apk::AppReport;
use aemu_emulator::EmulatorClient;
use aemu_sdk::UserError;
use tokio::task::AbortHandle;

use crate::launcher::{LAUNCH_TIMEOUT, LaunchAction, LaunchSpec, launch_argv};
use crate::logevents::{CrashGroup, LineKind, crash_groups, is_package_process, started_pids};
use crate::secrets::redact_secrets;
use crate::state::{SharedCore, uerr};
use crate::timeline::{DeviceClock, log_time_of};
use crate::tools::{ToolUpdate, emit};

/// The most activities one sweep starts; a larger app is swept by filter.
pub const MAX_SWEEP: usize = 200;
/// How long each activity is given to draw before its screenshot.
pub const SWEEP_SETTLE: Duration = Duration::from_secs(2);

/// Why a sweep of more than [`MAX_SWEEP`] activities is refused.
pub const SWEEP_TOO_MANY: &str = "A sweep starts at most 200 activities. Filter the exported components to 200 or fewer, then sweep again.";
/// Why a second sweep on the same device is refused.
pub const SWEEP_RUNNING: &str = "A sweep is already running on this device. Stop it first.";

/// The most bytes of `logcat` read after each launch.
const LOG_CAP: usize = 2 * 1024 * 1024;
/// The most log lines parsed after each launch.
const MAX_LOG_LINES: usize = 20_000;
/// How long the `logcat` read may take.
const LOG_TIMEOUT: Duration = Duration::from_secs(15);
/// The window starts this much before the launch: the device's clock is
/// known to the second only.
const WINDOW_MARGIN: Duration = Duration::from_secs(1);
/// Kept past the launcher's own limit, for adb's exit after it kills.
const LAUNCH_SLACK: Duration = Duration::from_secs(10);
/// The most lines of a crash kept in its text.
const CRASH_LINES: usize = 40;
/// The most bytes of a crash's text.
const CRASH_TEXT: usize = 4096;
/// The most characters of a refusal's line.
const REFUSAL_LINE: usize = 512;

/// How one activity of a sweep ended.
#[derive(Clone, PartialEq, Eq)]
pub enum SweepResult {
    /// It started and no crash of the app was seen.
    Shown,
    /// The app crashed: the crash's text (device output, plain).
    Crashed(String),
    /// The launch was refused: the line that says why.
    Refused(String),
    /// The launch ran past [`crate::LAUNCH_TIMEOUT`] and was stopped.
    Timeout,
}

impl fmt::Debug for SweepResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SweepResult::Shown => f.write_str("Shown"),
            SweepResult::Crashed(t) => write!(f, "Crashed({} bytes)", t.len()),
            SweepResult::Refused(t) => write!(f, "Refused({} bytes)", t.len()),
            SweepResult::Timeout => f.write_str("Timeout"),
        }
    }
}

/// A request about a device's sweep (`ToolCommand::Sweep`).
#[derive(Clone, PartialEq, Eq)]
pub enum SweepCommand {
    /// Sweeps `activities` (exported activities of `package`, at most
    /// [`MAX_SWEEP`]) on `device`, which must be the command's device.
    Start {
        device: String,
        package: String,
        activities: Vec<String>,
    },
    /// Stops the sweep running on this device.
    Stop(String),
}

impl fmt::Debug for SweepCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SweepCommand::Start {
                device,
                package,
                activities,
            } => f
                .debug_struct("Start")
                .field("device_len", &device.len())
                .field("package_len", &package.len())
                .field("activities", &activities.len())
                .finish(),
            SweepCommand::Stop(device) => write!(f, "Stop({} bytes)", device.len()),
        }
    }
}

/// What a sweep reports (`ToolUpdate::Sweep`).
#[derive(Clone, PartialEq, Eq)]
pub enum SweepUpdate {
    /// Activity `index` of the list (`name`) ended: its result and its
    /// screenshot (PNG), sent once and not kept by the core.
    Row {
        index: usize,
        name: String,
        result: SweepResult,
        /// The result's device text with what looks like a secret hidden
        /// (redacted before any cut), when it has any: shown until "Show
        /// secret text", and the only form a saved sheet writes.
        hidden: Option<String>,
        png: Option<Vec<u8>>,
    },
    /// The sweep ended: `stopped` when Stop, the device's stop, the window's
    /// close or a refusal ended it before the last activity.
    Done { stopped: bool },
}

impl fmt::Debug for SweepUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SweepUpdate::Row {
                index,
                name,
                result,
                hidden,
                png,
            } => f
                .debug_struct("Row")
                .field("index", index)
                .field("name_len", &name.len())
                .field("result", result)
                .field("hidden_len", &hidden.as_ref().map(String::len))
                .field("png_len", &png.as_ref().map(Vec::len))
                .finish(),
            SweepUpdate::Done { stopped } => {
                f.debug_struct("Done").field("stopped", stopped).finish()
            }
        }
    }
}

/// The consent asked before a sweep of `n` activities of `package`.
pub fn sweep_consent(n: usize, package: &str) -> String {
    format!(
        "Launch each of {n} exported activities of `{package}` in turn, stopping the app between them."
    )
}

/// The text of the crash `logevents` finds in `lines` (a
/// `logcat -v threadtime` read) at `pid`, the pid `package` was started
/// with for this launch: the crash marker `logevents` opens at that pid
/// and the lines of its group, plain and capped. A Java crash whose
/// `Process:` line names another process or pid isn't this launch's.
/// `None` when there is none.
pub fn crash_in(lines: &[LogLine], package: &str, pid: u32) -> Option<String> {
    crash_full(lines, package, pid).map(|t| cut_crash(&t))
}

/// [`crash_in`] before its byte cut (at most [`CRASH_LINES`] lines), so
/// secrets can be hidden in the whole text before it is cut.
fn crash_full(lines: &[LogLine], package: &str, pid: u32) -> Option<String> {
    crash_groups(lines)
        .into_iter()
        .filter(|g| g.pid == pid)
        .find(|g| names_this_launch(lines, g, package, pid))
        .map(|g| crash_text(lines, &g))
}

/// A row's device text, cut by `cut`, and its form with secrets hidden:
/// redacted over the whole text first, then cut, so a cut never keeps part
/// of a secret. `None` when nothing looks secret.
fn with_hidden(full: &str, cut: impl Fn(&str) -> String) -> (String, Option<String>) {
    let hidden = match redact_secrets(full) {
        std::borrow::Cow::Owned(r) => Some(cut(&r)),
        std::borrow::Cow::Borrowed(_) => None,
    };
    (cut(full), hidden)
}

/// A Java crash names its process in a `Process: <name>, PID: <pid>` line;
/// a group whose line names another process or pid isn't this launch's.
fn names_this_launch(lines: &[LogLine], g: &CrashGroup, package: &str, pid: u32) -> bool {
    if g.kind != LineKind::Crash {
        return true;
    }
    let named = g
        .lines
        .iter()
        .filter_map(|&i| lines.get(i))
        .find_map(|l| l.message.strip_prefix("Process: "));
    match named.and_then(|rest| rest.split_once(", PID: ")) {
        Some((process, said)) => {
            is_package_process(process, package) && said.trim().parse::<u32>().ok() == Some(pid)
        }
        // A cut or unusual report: the marker's pid is the launch's.
        None => named.is_none(),
    }
}

/// The group's lines as plain text, at most [`CRASH_LINES`] lines (each
/// already capped by the log parser); the caller cuts it to
/// [`CRASH_TEXT`] bytes.
fn crash_text(lines: &[LogLine], g: &CrashGroup) -> String {
    g.lines
        .iter()
        .filter_map(|&i| lines.get(i))
        .take(CRASH_LINES)
        .map(|l| sanitize_line(&l.message, false))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The whole lines of `text` that fit in [`CRASH_TEXT`] bytes (the first
/// one cut when it alone is longer).
fn cut_crash(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let sep = usize::from(!out.is_empty());
        if out.len() + sep + line.len() > CRASH_TEXT {
            if out.is_empty() {
                out = cut_chars(line, CRASH_TEXT);
            }
            break;
        }
        if sep == 1 {
            out.push('\n');
        }
        out.push_str(line);
    }
    out
}

/// `s` cut to at most `max` bytes, at a character boundary.
fn cut_chars(s: &str, max: usize) -> String {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default().to_owned()
}

/// What one sweep runs over: the checked list, the report the launches
/// are checked against, and whether they go through `su 2000`.
pub(crate) struct Plan {
    pub package: String,
    pub activities: Vec<String>,
    pub report: Arc<AppReport>,
    pub as_shell_user: bool,
}

/// How a launch went.
pub(crate) enum Launched {
    /// The command ran (and was stopped at its limit when `timed_out`).
    Ran {
        output: String,
        exit: Option<i32>,
        timed_out: bool,
    },
    /// It never started (su couldn't switch, adb failed): why.
    NotStarted { why: String, timed_out: bool },
}

/// The device side of a sweep: the live device, or a fake in tests.
pub(crate) trait SweepDevice: Send + Sync + 'static {
    /// `am force-stop <package>`.
    fn force_stop(&self, package: &str) -> impl Future<Output = ()> + Send;
    /// The device's Logcat time now, less a margin (`-T`'s argument).
    fn log_time_now(&self) -> String;
    /// Runs the launcher's argv, within [`LAUNCH_TIMEOUT`].
    fn launch(&self, argv: &[String]) -> impl Future<Output = Launched> + Send;
    /// Waits [`SWEEP_SETTLE`].
    fn settle(&self) -> impl Future<Output = ()> + Send;
    /// One screenshot (PNG), if the emulator gives one.
    fn screenshot(&self) -> impl Future<Output = Option<Vec<u8>>> + Send;
    /// The crash and system log lines since `since`.
    fn log_lines(&self, since: &str) -> impl Future<Output = Vec<LogLine>> + Send;
    /// `system_server`'s pid, read from the device at the start.
    fn system_pid(&self) -> Option<u32>;
}

/// Sweeps `plan` on `dev`, one activity after another; each row goes to
/// `send`, which says whether the sweep is still wanted. Its screenshot is
/// moved into the row, never copied or kept. The app is stopped once more
/// after the last activity.
pub(crate) async fn run_sweep<D: SweepDevice>(
    dev: &D,
    plan: &Plan,
    mut send: impl FnMut(SweepUpdate) -> bool,
) {
    for (index, name) in plan.activities.iter().enumerate() {
        let (result, hidden, png) = sweep_one(dev, plan, name).await;
        let row = SweepUpdate::Row {
            index,
            name: name.clone(),
            result,
            hidden,
            png,
        };
        if !send(row) {
            return;
        }
    }
    dev.force_stop(&plan.package).await;
}

/// One activity's result, its device text with secrets hidden (if any)
/// and its screenshot.
type Swept = (SweepResult, Option<String>, Option<Vec<u8>>);

/// A refusal of `line` (device text, whole): cut, with its hidden form.
fn refused_row(line: &str) -> Swept {
    let (text, hidden) = with_hidden(line, cut_line);
    (SweepResult::Refused(text), hidden, None)
}

/// One activity: stop, launch, settle, screenshot, crash read.
async fn sweep_one<D: SweepDevice>(dev: &D, plan: &Plan, activity: &str) -> Swept {
    let spec = start_spec(&plan.package, activity);
    let argv = match launch_argv(&spec, &plan.report, plan.as_shell_user) {
        Ok(argv) => argv,
        // Our own text: nothing to hide.
        Err(e) => return (SweepResult::Refused(e.text()), None, None),
    };
    dev.force_stop(&plan.package).await;
    let since = dev.log_time_now();
    // The launcher stops itself at its limit; this only backs it up.
    let launched = tokio::time::timeout(LAUNCH_TIMEOUT + LAUNCH_SLACK, dev.launch(&argv)).await;
    let timed_out = match launched {
        Err(_) => true,
        Ok(Launched::NotStarted {
            timed_out: true, ..
        }) => true,
        Ok(Launched::NotStarted { why, .. }) => {
            return refused_row(&first_line(&why));
        }
        Ok(Launched::Ran {
            output,
            exit,
            timed_out,
        }) => {
            if !timed_out && let Some(line) = refusal_line(&output, exit) {
                return refused_row(&line);
            }
            timed_out
        }
    };
    if !timed_out {
        dev.settle().await;
    }
    let png = dev.screenshot().await;
    let lines = dev.log_lines(&since).await;
    let crash = started_pids(&lines, dev.system_pid(), &plan.package)
        .into_iter()
        .find_map(|pid| crash_full(&lines, &plan.package, pid));
    match (crash, timed_out) {
        (Some(full), _) => {
            let (text, hidden) = with_hidden(&full, cut_crash);
            (SweepResult::Crashed(text), hidden, png)
        }
        (None, true) => (SweepResult::Timeout, None, png),
        (None, false) => (SweepResult::Shown, None, png),
    }
}

/// The line of `am start`'s output that says why it refused, if it did:
/// a permission denial first, then an `Error` line, then an exception; on
/// a failing exit with none of those, its last line. Plain and whole (the
/// caller cuts it).
fn refusal_line(output: &str, exit: Option<i32>) -> Option<String> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let pick = lines
        .iter()
        .find(|l| l.contains("Permission Denial"))
        .or_else(|| lines.iter().find(|l| l.starts_with("Error")))
        .or_else(|| {
            lines
                .iter()
                .find(|l| l.contains("Exception") && !l.starts_with("at "))
        });
    if let Some(line) = pick {
        return Some(first_line(line));
    }
    match exit {
        Some(code) if code != 0 => Some(
            lines
                .last()
                .map(|l| first_line(l))
                .unwrap_or_else(|| format!("am ended with exit code {code}.")),
        ),
        _ => None,
    }
}

/// The first non-empty line of device or our text, plain and whole.
fn first_line(text: &str) -> String {
    let first = text.lines().map(str::trim).find(|l| !l.is_empty());
    sanitize_line(first.unwrap_or_default(), false)
}

/// A refusal's line cut to [`REFUSAL_LINE`] characters.
fn cut_line(line: &str) -> String {
    match line.char_indices().nth(REFUSAL_LINE) {
        Some((i, _)) => line.get(..i).unwrap_or_default().to_owned(),
        None => line.to_owned(),
    }
}

/// The sweep running on each device (at most one per device).
#[derive(Default)]
pub(crate) struct Sweeps {
    map: Mutex<HashMap<String, Running>>,
    generation: AtomicU64,
}

/// A running sweep: its generation and task. It holds no row or image.
struct Running {
    generation: u64,
    task: Option<AbortHandle>,
}

impl Sweeps {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Running>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn is_running(&self, id: &str) -> bool {
        self.lock().contains_key(id)
    }

    /// Registers a sweep on `id`; its generation, or `None` when one runs.
    pub(crate) fn begin(&self, id: &str) -> Option<u64> {
        let mut map = self.lock();
        if map.contains_key(id) {
            return None;
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        map.insert(
            id.to_owned(),
            Running {
                generation,
                task: None,
            },
        );
        Some(generation)
    }

    /// Keeps `task` as the sweep's, or aborts it when the sweep already
    /// ended.
    fn set_task(&self, id: &str, generation: u64, task: AbortHandle) {
        match self.lock().get_mut(id) {
            Some(r) if r.generation == generation => r.task = Some(task),
            _ => task.abort(),
        }
    }

    /// Sends `update` while generation `generation` is `id`'s sweep (under
    /// the lock, so nothing is sent after the sweep was ended).
    fn send(&self, core: &SharedCore, id: &str, generation: u64, update: ToolUpdate) -> bool {
        let map = self.lock();
        let current = map.get(id).is_some_and(|r| r.generation == generation);
        if current {
            emit(core, id, update);
        }
        current
    }

    /// The sweep ended by itself: it goes, then `last` is sent.
    fn finish(&self, core: &SharedCore, id: &str, generation: u64, last: Vec<ToolUpdate>) {
        let mut map = self.lock();
        if map.get(id).is_some_and(|r| r.generation == generation) {
            map.remove(id);
            for u in last {
                emit(core, id, u);
            }
        }
    }

    /// Ends `id`'s sweep, if any: its task is aborted. Whether one ran.
    fn end(&self, id: &str) -> bool {
        let Some(r) = self.lock().remove(id) else {
            return false;
        };
        if let Some(task) = r.task {
            task.abort();
        }
        true
    }

    fn end_all(&self) {
        for (_, r) in self.lock().drain() {
            if let Some(task) = r.task {
                task.abort();
            }
        }
    }
}

/// The `StartActivity` spec of `activity`.
fn start_spec(package: &str, activity: &str) -> LaunchSpec {
    LaunchSpec {
        package: package.to_owned(),
        component: activity.to_owned(),
        action: LaunchAction::StartActivity,
        intent_action: String::new(),
        categories: Vec::new(),
        data: String::new(),
        extras: Vec::new(),
        provider: None,
    }
}

fn refused(why: impl Into<String>) -> UserError {
    uerr("The sweep wasn't started", why, "")
}

/// The checked list of a Start for device `id`: each activity once, in
/// order. Each is checked again against the report when it is launched.
fn check_start(
    id: &str,
    device: &str,
    package: &str,
    activities: &[String],
) -> Result<Vec<String>, UserError> {
    if device != id {
        return Err(refused("The sweep was asked for another device's window."));
    }
    if !valid_package_name(package) {
        return Err(refused("That isn't an app's package name."));
    }
    let mut list: Vec<String> = Vec::new();
    for a in activities {
        if !list.contains(a) {
            list.push(a.clone());
        }
    }
    if list.is_empty() {
        return Err(refused("The app has no exported activities to sweep."));
    }
    if list.len() > MAX_SWEEP {
        return Err(refused(SWEEP_TOO_MANY));
    }
    Ok(list)
}

/// Runs the sweep `prepare` makes ready, as generation `generation` of
/// `id`'s sweep (registered by [`Sweeps::begin`]). A failed `prepare` is
/// answered with its refusal and the sweep's end.
pub(crate) fn spawn<D, F>(core: &SharedCore, id: &str, generation: u64, prepare: F)
where
    D: SweepDevice,
    F: Future<Output = Result<(D, Plan), UserError>> + Send + 'static,
{
    let task = tokio::spawn({
        let (core, id) = (core.clone(), id.to_owned());
        async move {
            let (dev, plan) = match prepare.await {
                Ok(ready) => ready,
                Err(e) => {
                    let last = vec![
                        ToolUpdate::Failed(e),
                        ToolUpdate::Sweep(SweepUpdate::Done { stopped: true }),
                    ];
                    core.sweeps.finish(&core, &id, generation, last);
                    return;
                }
            };
            run_sweep(&dev, &plan, |u| {
                core.sweeps
                    .send(&core, &id, generation, ToolUpdate::Sweep(u))
            })
            .await;
            let done = ToolUpdate::Sweep(SweepUpdate::Done { stopped: false });
            core.sweeps.finish(&core, &id, generation, vec![done]);
        }
    });
    core.sweeps.set_task(id, generation, task.abort_handle());
}

/// Makes the live device and the plan ready: the app's report (cached, or
/// made now), the device as the launcher reaches it, its gRPC client, its
/// clock and `system_server`'s pid.
async fn prepare(
    core: SharedCore,
    id: String,
    package: String,
    activities: Vec<String>,
) -> Result<(LiveDevice, Plan), UserError> {
    let report = crate::apkscan::report_for(&core, &id, &package).await?;
    let t = crate::tools::target(&core, &id).await?;
    let client = core.client(&id)?;
    let clock = crate::timeline::read(&core, &id).await?;
    let system_pid = crate::tools::system_server_pid(&t.adb, &t.serial).await;
    let as_shell_user = crate::launcher::shell_user_for(t.kind, t.root);
    let dev = LiveDevice {
        adb: t.adb,
        serial: t.serial,
        client,
        clock,
        system_pid,
        as_shell_user,
        settle: SWEEP_SETTLE,
    };
    let plan = Plan {
        package,
        activities,
        report,
        as_shell_user,
    };
    Ok((dev, plan))
}

/// The running device a sweep talks to.
pub(crate) struct LiveDevice {
    adb: Adb,
    serial: String,
    client: EmulatorClient,
    clock: DeviceClock,
    system_pid: Option<u32>,
    as_shell_user: bool,
    settle: Duration,
}

impl SweepDevice for LiveDevice {
    async fn force_stop(&self, package: &str) {
        // A failed stop still lets the launch say what happened.
        let _ = self.adb.force_stop(&self.serial, package).await;
    }

    fn log_time_now(&self) -> String {
        let at = time::OffsetDateTime::now_utc() - WINDOW_MARGIN;
        log_time_of(at, self.clock)
    }

    async fn launch(&self, argv: &[String]) -> Launched {
        live_launch(&self.adb, &self.serial, argv, self.as_shell_user).await
    }

    async fn settle(&self) {
        tokio::time::sleep(self.settle).await;
    }

    async fn screenshot(&self) -> Option<Vec<u8>> {
        self.client.screenshot_png().await.ok()
    }

    async fn log_lines(&self, since: &str) -> Vec<LogLine> {
        let args = [
            "logcat",
            "-b",
            "crash,system",
            "-d",
            "-v",
            "threadtime",
            "-T",
            since,
        ];
        let Ok(out) = self
            .adb
            .exec_out_bytes(&self.serial, &args, LOG_CAP, LOG_TIMEOUT)
            .await
        else {
            return Vec::new();
        };
        String::from_utf8_lossy(&out.bytes)
            .lines()
            .take(MAX_LOG_LINES)
            .filter_map(aemu_adb::parse_threadtime)
            .collect()
    }

    fn system_pid(&self) -> Option<u32> {
        self.system_pid
    }
}

/// One launch through the launcher's own run, within [`LAUNCH_TIMEOUT`].
async fn live_launch(adb: &Adb, serial: &str, argv: &[String], as_shell_user: bool) -> Launched {
    let started = tokio::time::Instant::now();
    match crate::launcher::run_launch(adb, serial, argv, as_shell_user, LAUNCH_TIMEOUT).await {
        Ok(run) => Launched::Ran {
            output: run.output.0,
            exit: run.exit,
            timed_out: run.timed_out,
        },
        Err(e) => Launched::NotStarted {
            why: e.next_step,
            timed_out: started.elapsed() >= LAUNCH_TIMEOUT,
        },
    }
}

/// `ToolCommand::Sweep`, settled in arrival order (a Stop right after a
/// Start finds it). Returns the answers to send now.
pub(crate) fn handle(core: &SharedCore, id: &str, cmd: SweepCommand) -> Vec<ToolUpdate> {
    match cmd {
        SweepCommand::Stop(_) => stop(core, id),
        SweepCommand::Start {
            device,
            package,
            activities,
        } => {
            let list = match check_start(id, &device, &package, &activities) {
                Ok(list) => list,
                Err(e) => {
                    return vec![
                        ToolUpdate::Failed(e),
                        ToolUpdate::Sweep(SweepUpdate::Done { stopped: true }),
                    ];
                }
            };
            // The running sweep goes on (its own Done comes later).
            let Some(generation) = core.sweeps.begin(id) else {
                return vec![ToolUpdate::Failed(refused(SWEEP_RUNNING))];
            };
            let ready = prepare(core.clone(), id.to_owned(), package, list);
            spawn(core, id, generation, ready);
            Vec::new()
        }
    }
}

/// Ends `id`'s sweep: its end, if one ran.
fn stop(core: &SharedCore, id: &str) -> Vec<ToolUpdate> {
    if core.sweeps.end(id) {
        vec![ToolUpdate::Sweep(SweepUpdate::Done { stopped: true })]
    } else {
        Vec::new()
    }
}

/// The device's window closed: its sweep ends.
pub(crate) fn window_closed(core: &SharedCore, id: &str) {
    for u in stop(core, id) {
        emit(core, id, u);
    }
}

/// The device stopped, failed, or is about to stop or restart: its sweep
/// ends, and the window hears it.
pub(crate) fn device_gone(core: &SharedCore, id: &str) {
    for u in stop(core, id) {
        emit(core, id, u);
    }
}

/// Quit: every sweep ends.
pub(crate) fn quit(core: &SharedCore) {
    core.sweeps.end_all();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launcher::tests::report;
    use crate::{Command, Event};
    use aemu_platform::AppPaths;
    use aemu_testkit::fixtures::LOGCAT_CRASH;
    use std::sync::mpsc::Receiver;

    const PKG: &str = "com.example.app";
    const MAIN: &str = "com.example.app.Main";
    const LINK: &str = "com.example.app.Link";
    const DEV: &str = "dev-1";
    /// `system_server` in the test logs.
    const SYS: u32 = 1830;

    fn lines(text: &str) -> Vec<LogLine> {
        text.lines()
            .filter_map(aemu_adb::parse_threadtime)
            .collect()
    }

    fn plan(activities: &[&str]) -> Plan {
        Plan {
            package: PKG.into(),
            activities: activities.iter().map(|a| (*a).to_owned()).collect(),
            report: Arc::new(report()),
            as_shell_user: false,
        }
    }

    /// A launch the device answered `am start -W` for.
    fn ok_launch() -> Launched {
        Launched::Ran {
            output: "Starting: Intent { cmp=com.example.app/.Main }\nStatus: ok\nComplete".into(),
            exit: Some(0),
            timed_out: false,
        }
    }

    /// The log of a launch that started `pid` for `PKG` and crashed it.
    fn crash_log(pid: u32) -> String {
        format!(
            "12-15 10:23:45.678  {SYS}  1851 I ActivityManager: Start proc {pid}:{PKG}/u0a190 for next-top-activity {{{PKG}/{MAIN}}}\n\
             12-15 10:23:46.120  {pid}  {pid} E AndroidRuntime: FATAL EXCEPTION: main\n\
             12-15 10:23:46.121  {pid}  {pid} E AndroidRuntime: Process: {PKG}, PID: {pid}\n\
             12-15 10:23:46.122  {pid}  {pid} E AndroidRuntime: java.lang.IllegalStateException: boom\n\
             12-15 10:23:46.200  {SYS}  1851 I ActivityManager: Process {PKG} (pid {pid}) has died: fg TOP\n"
        )
    }

    /// A device whose answers the test sets; it records each step.
    #[derive(Default)]
    struct FakeDevice {
        steps: Arc<Mutex<Vec<String>>>,
        /// Launch answers in order (an ok launch when they run out).
        launches: Mutex<Vec<Launched>>,
        /// Log reads in order (none when they run out).
        logs: Mutex<Vec<String>>,
        /// The addresses of the screenshots' bytes, in order.
        shots: Arc<Mutex<Vec<usize>>>,
        /// The settle never ends.
        hang_settle: bool,
        system_pid: Option<u32>,
    }

    impl FakeDevice {
        fn step(&self, s: impl Into<String>) {
            self.steps.lock().unwrap().push(s.into());
        }
    }

    impl SweepDevice for FakeDevice {
        async fn force_stop(&self, package: &str) {
            self.step(format!("force-stop {package}"));
        }
        fn log_time_now(&self) -> String {
            "12-15 10:23:45.000".into()
        }
        async fn launch(&self, argv: &[String]) -> Launched {
            self.step(format!(
                "launch {}",
                argv.last().cloned().unwrap_or_default()
            ));
            let mut l = self.launches.lock().unwrap();
            if l.is_empty() {
                ok_launch()
            } else {
                l.remove(0)
            }
        }
        async fn settle(&self) {
            self.step("settle");
            if self.hang_settle {
                std::future::pending::<()>().await;
            }
        }
        async fn screenshot(&self) -> Option<Vec<u8>> {
            self.step("shot");
            let png = b"\x89PNG\r\n\x1a\nfake".to_vec();
            self.shots.lock().unwrap().push(png.as_ptr() as usize);
            Some(png)
        }
        async fn log_lines(&self, since: &str) -> Vec<LogLine> {
            self.step(format!("crash-read {since}"));
            let mut l = self.logs.lock().unwrap();
            if l.is_empty() {
                vec![]
            } else {
                lines(&l.remove(0))
            }
        }
        fn system_pid(&self) -> Option<u32> {
            self.system_pid
        }
    }

    async fn collect(dev: &FakeDevice, p: &Plan) -> Vec<SweepUpdate> {
        let mut out = vec![];
        run_sweep(dev, p, |u| {
            out.push(u);
            true
        })
        .await;
        out
    }

    fn results(ups: &[SweepUpdate]) -> Vec<SweepResult> {
        ups.iter()
            .filter_map(|u| match u {
                SweepUpdate::Row { result, .. } => Some(result.clone()),
                SweepUpdate::Done { .. } => None,
            })
            .collect()
    }

    fn core() -> (tempfile::TempDir, SharedCore, Receiver<Event>) {
        let dir = tempfile::tempdir().unwrap();
        let (core, rx) = crate::test_core(AppPaths::from_root(dir.path().join("data")));
        (dir, core, rx)
    }

    fn sweep_events(rx: &Receiver<Event>) -> Vec<SweepUpdate> {
        rx.try_iter()
            .filter_map(|e| match e {
                Event::Tool {
                    update: ToolUpdate::Sweep(u),
                    ..
                } => Some(u),
                _ => None,
            })
            .collect()
    }

    fn start_cmd(activities: &[&str]) -> SweepCommand {
        SweepCommand::Start {
            device: DEV.into(),
            package: PKG.into(),
            activities: activities.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    /// Starts a sweep of `activities` on `DEV` with `dev` as its device.
    fn start_fake(core: &SharedCore, dev: FakeDevice, activities: &[&str]) {
        let generation = core.sweeps.begin(DEV).expect("starts");
        let p = plan(activities);
        spawn(core, DEV, generation, async move { Ok((dev, p)) });
    }

    async fn wait_for(steps: &Arc<Mutex<Vec<String>>>, step: &str) {
        for _ in 0..500 {
            if steps.lock().unwrap().iter().any(|s| s == step) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no {step}: {:?}", steps.lock().unwrap());
    }

    async fn wait_ended(core: &SharedCore) {
        for _ in 0..500 {
            if !core.sweeps.is_running(DEV) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the sweep didn't end");
    }

    #[test]
    fn consent_names_count_and_package() {
        assert_eq!(
            sweep_consent(12, PKG),
            "Launch each of 12 exported activities of `com.example.app` in turn, stopping the app between them."
        );
    }

    #[tokio::test]
    async fn over_200_refused_with_filter_hint() {
        let (_d, core, _rx) = core();
        let many: Vec<String> = (0..=MAX_SWEEP).map(|i| format!("{PKG}.A{i}")).collect();
        let cmd = SweepCommand::Start {
            device: DEV.into(),
            package: PKG.into(),
            activities: many.clone(),
        };
        let ups = handle(&core, DEV, cmd);
        let e = ups
            .iter()
            .find_map(|u| match u {
                ToolUpdate::Failed(e) => Some(e.clone()),
                _ => None,
            })
            .expect("refused");
        assert!(e.next_step.contains("200"), "{e:?}");
        assert!(e.next_step.contains("Filter"), "{e:?}");
        assert!(
            ups.iter()
                .any(|u| matches!(u, ToolUpdate::Sweep(SweepUpdate::Done { stopped: true })))
        );
        assert!(!core.sweeps.is_running(DEV));
        // Exactly 200 passes the check (a duplicate counted once).
        let mut two_hundred = many;
        two_hundred.truncate(MAX_SWEEP);
        two_hundred.push(format!("{PKG}.A0"));
        assert_eq!(
            check_start(DEV, DEV, PKG, &two_hundred).unwrap().len(),
            MAX_SWEEP
        );
        // None, another device's or a bad package is refused too.
        assert!(check_start(DEV, DEV, PKG, &[]).is_err());
        assert!(check_start(DEV, "dev-2", PKG, &[MAIN.into()]).is_err());
        assert!(check_start(DEV, DEV, "-x", &[MAIN.into()]).is_err());
    }

    /// Records the steps of a real device, in order.
    struct Recorder {
        inner: LiveDevice,
        steps: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Recorder {
        fn step(&self, s: &'static str) {
            self.steps.lock().unwrap().push(s);
        }
    }

    impl SweepDevice for Recorder {
        async fn force_stop(&self, package: &str) {
            self.step("force-stop");
            self.inner.force_stop(package).await;
        }
        fn log_time_now(&self) -> String {
            self.inner.log_time_now()
        }
        async fn launch(&self, argv: &[String]) -> Launched {
            self.step("launch");
            self.inner.launch(argv).await
        }
        async fn settle(&self) {
            self.step("settle");
            self.inner.settle().await;
        }
        async fn screenshot(&self) -> Option<Vec<u8>> {
            self.step("shot");
            self.inner.screenshot().await
        }
        async fn log_lines(&self, since: &str) -> Vec<LogLine> {
            self.step("crash-read");
            self.inner.log_lines(since).await
        }
        fn system_pid(&self) -> Option<u32> {
            self.inner.system_pid()
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn steps_in_order_force_stop_launch_settle_shot_crash_read() {
        use aemu_testkit::scripts::{AdbRule, argv, scripted_adb};
        let dir = tempfile::tempdir().unwrap();
        let (bin, log) = scripted_adb(
            dir.path(),
            &[
                AdbRule::ok("*\"'am' 'start'\"*", "Status: ok\nComplete\n"),
                AdbRule::ok("*\"'logcat'\"*", &crash_log(4242)),
            ],
        );
        let (port, fake, _server) = aemu_testkit::fake_grpc::start("tok").await;
        let client = EmulatorClient::connect(port, "tok").await.unwrap();
        let live = LiveDevice {
            adb: Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            client,
            clock: DeviceClock {
                offset_secs: 0,
                skew_secs: 0,
            },
            system_pid: Some(SYS),
            as_shell_user: false,
            settle: Duration::from_millis(10),
        };
        let rec = Recorder {
            inner: live,
            steps: Arc::default(),
        };
        let mut ups = vec![];
        run_sweep(&rec, &plan(&[MAIN, LINK]), |u| {
            ups.push(u);
            true
        })
        .await;
        let one = ["force-stop", "launch", "settle", "shot", "crash-read"];
        let mut want: Vec<&str> = one.iter().chain(one.iter()).copied().collect();
        want.push("force-stop");
        assert_eq!(*rec.steps.lock().unwrap(), want);
        // The adb calls in the same order, and two screenshots over gRPC.
        let sent: Vec<String> = argv(&log)
            .into_iter()
            .filter(|l| l.starts_with('\''))
            .collect();
        let kinds: Vec<&str> = sent
            .iter()
            .map(|l| {
                if l.starts_with("'am' 'force-stop' 'com.example.app'") {
                    "force-stop"
                } else if l.starts_with("'am' 'start' '-W' '-n'") {
                    "launch"
                } else if l
                    .starts_with("'logcat' '-b' 'crash,system' '-d' '-v' 'threadtime' '-T' '")
                {
                    "crash-read"
                } else {
                    "other"
                }
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "force-stop",
                "launch",
                "crash-read",
                "force-stop",
                "launch",
                "crash-read",
                "force-stop"
            ],
            "{sent:?}"
        );
        let shots = fake
            .calls()
            .iter()
            .filter(|c| c.starts_with("get_screenshot"))
            .count();
        assert_eq!(shots, 2);
        // Each row: the crash of the pid its launch started, and the PNG.
        assert_eq!(ups.len(), 2);
        for (i, u) in ups.iter().enumerate() {
            let SweepUpdate::Row {
                index,
                name,
                result,
                png,
                ..
            } = u
            else {
                panic!("{u:?}")
            };
            assert_eq!(*index, i);
            assert_eq!(name, [MAIN, LINK][i]);
            assert!(matches!(result, SweepResult::Crashed(t) if t.contains("boom")));
            assert_eq!(png.as_deref(), Some(aemu_testkit::fake_grpc::FAKE_PNG));
        }
    }

    #[test]
    fn crash_attributed_by_process_and_pid() {
        let l = lines(LOGCAT_CRASH);
        // The crash marker of the launch's pid, through logevents.
        let java = crash_in(&l, "com.example.notes", 4021).expect("a crash");
        assert!(java.starts_with("FATAL EXCEPTION: main"), "{java}");
        assert!(java.contains("Process: com.example.notes, PID: 4021"));
        assert!(java.contains("java.lang.IllegalStateException: boom"));
        // Another pid's is not this launch's.
        assert_eq!(crash_in(&l, "com.example.notes", 4099), None);
        // A Java crash whose Process line names another app isn't counted.
        let java_only: String = LOGCAT_CRASH
            .lines()
            .filter(|x| !x.contains(" F "))
            .map(|x| format!("{x}\n"))
            .collect();
        assert_eq!(crash_in(&lines(&java_only), "com.other.app", 4021), None);
        // A process of the package (`pkg:name`) counts.
        let svc = java_only.replace(
            "Process: com.example.notes,",
            "Process: com.example.notes:remote,",
        );
        assert!(crash_in(&lines(&svc), "com.example.notes", 4021).is_some());
        // A Process line naming another pid isn't this launch's.
        let other_pid = java_only.replace("PID: 4021", "PID: 4022");
        assert_eq!(
            crash_in(&lines(&other_pid), "com.example.notes", 4021),
            None
        );
        // A native crash: the libc marker of the pid.
        let native: String = LOGCAT_CRASH
            .lines()
            .filter(|x| !x.contains("AndroidRuntime"))
            .map(|x| format!("{x}\n"))
            .collect();
        let n = crash_in(&lines(&native), "com.example.notes", 4021).expect("native");
        assert!(n.starts_with("Fatal signal 11"), "{n}");
        // The launch's pid comes from system_server's verified Start proc.
        assert_eq!(started_pids(&l, Some(SYS), "com.example.notes"), [4021]);
        assert!(started_pids(&l, None, "com.example.notes").is_empty());
        assert!(started_pids(&l, Some(9), "com.example.notes").is_empty());
        // The text is capped.
        let long: String = (0..500)
            .map(|i| {
                format!(
                    "12-15 10:23:46.{:03}  4021  4021 E AndroidRuntime: \tat f{i}\n",
                    i % 1000
                )
            })
            .collect();
        let big = format!(
            "12-15 10:23:46.100  4021  4021 E AndroidRuntime: FATAL EXCEPTION: main\n{long}"
        );
        let t = crash_in(&lines(&big), "com.example.notes", 4021).unwrap();
        assert!(
            t.lines().count() <= CRASH_LINES && t.len() <= CRASH_TEXT,
            "{}",
            t.len()
        );
    }

    #[tokio::test]
    async fn crash_row_through_the_sweep() {
        let dev = FakeDevice {
            logs: Mutex::new(vec![crash_log(4242), String::new()]),
            system_pid: Some(SYS),
            ..FakeDevice::default()
        };
        let r = results(&collect(&dev, &plan(&[MAIN, LINK])).await);
        assert!(
            matches!(&r[0], SweepResult::Crashed(t) if t.contains("boom")),
            "{r:?}"
        );
        assert_eq!(r[1], SweepResult::Shown);
        // Without system_server's pid no launch pid is known: nothing is
        // blamed.
        let dev = FakeDevice {
            logs: Mutex::new(vec![crash_log(4242)]),
            ..FakeDevice::default()
        };
        assert_eq!(
            results(&collect(&dev, &plan(&[MAIN])).await),
            [SweepResult::Shown]
        );
    }

    #[test]
    fn crash_lines_mutations_never_panic() {
        // A small xorshift: the same cases every run.
        let mut seed: u64 = 0x5eed_0030;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = format!("{LOGCAT_CRASH}{}", crash_log(4242)).into_bytes();
        for _ in 0..800 {
            let mut bytes = base.clone();
            for _ in 0..(next() % 12) {
                let at = (next() as usize) % (bytes.len() + 1);
                match next() % 3 {
                    0 => bytes.insert(at, next() as u8),
                    1 if at < bytes.len() => {
                        bytes.remove(at);
                    }
                    _ if at < bytes.len() => bytes[at] = next() as u8,
                    _ => {}
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            let l = lines(&text);
            for pid in [4021, 4242, 0, u32::MAX] {
                let _ = crash_in(&l, PKG, pid);
                let _ = crash_in(&l, "com.example.notes", pid);
            }
            let _ = started_pids(&l, Some(SYS), PKG);
            // A truncation.
            let cut = (next() as usize) % (text.len() + 1);
            if text.is_char_boundary(cut) {
                let _ = crash_in(&lines(&text[..cut]), "com.example.notes", 4021);
            }
        }
        // Random text.
        for _ in 0..500 {
            let len = (next() % 400) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = crash_in(&lines(&String::from_utf8_lossy(&bytes)), PKG, 1);
        }
    }

    #[tokio::test]
    async fn launch_refusal_shows_its_line() {
        let denied = "Starting: Intent { cmp=com.example.app/.Main }\n\
                      Exception occurred while executing 'start':\n\
                      java.lang.SecurityException: Permission Denial: starting Intent { cmp=com.example.app/.Main } not exported from uid 10190\n\
                      \tat com.android.server.am.ActivityTaskSupervisor.checkStartAnyActivityPermission(ActivityTaskSupervisor.java:1100)";
        let dev = FakeDevice {
            launches: Mutex::new(vec![
                Launched::Ran {
                    output: denied.into(),
                    exit: Some(255),
                    timed_out: false,
                },
                Launched::Ran {
                    output: "Error: Activity class {com.example.app/com.example.app.Link} does not exist.".into(),
                    exit: Some(0),
                    timed_out: false,
                },
                Launched::NotStarted {
                    why: "su couldn't switch to the shell user (2000) on this device.".into(),
                    timed_out: false,
                },
            ]),
            ..FakeDevice::default()
        };
        let ups = collect(&dev, &plan(&[MAIN, LINK, MAIN, "com.example.app.Rx"])).await;
        let r = results(&ups);
        assert!(
            matches!(&r[0], SweepResult::Refused(l) if l.starts_with("java.lang.SecurityException: Permission Denial")),
            "{:?}",
            r[0]
        );
        assert!(matches!(&r[1], SweepResult::Refused(l) if l.starts_with("Error: Activity class")));
        assert!(matches!(&r[2], SweepResult::Refused(l) if l.contains("su couldn't switch")));
        // A receiver isn't an activity: refused by the launcher's own check,
        // before anything runs.
        assert!(
            matches!(&r[3], SweepResult::Refused(l) if *l == crate::LaunchError::WrongKind.text())
        );
        // A refused launch has no settle and no screenshot.
        let steps = dev.steps.lock().unwrap().clone();
        assert!(
            !steps.iter().any(|s| s == "shot" || s == "settle"),
            "{steps:?}"
        );
        assert_eq!(steps.iter().filter(|s| s.starts_with("launch")).count(), 3);
        assert!(
            ups.iter()
                .all(|u| !matches!(u, SweepUpdate::Row { png: Some(_), .. }))
        );
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn timeout_after_20_s() {
        assert_eq!(LAUNCH_TIMEOUT, Duration::from_secs(20));
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "exec sleep 600");
        let adb = Adb::new(bin, 5137, vec![]);
        let argv = launch_argv(&start_spec(PKG, MAIN), &report(), false).unwrap();
        let t0 = tokio::time::Instant::now();
        let got = live_launch(&adb, "emulator-5554", &argv, false).await;
        let took = t0.elapsed();
        assert!(matches!(
            got,
            Launched::Ran {
                timed_out: true,
                ..
            }
        ));
        assert!(
            took >= LAUNCH_TIMEOUT && took < LAUNCH_TIMEOUT + Duration::from_secs(1),
            "{took:?}"
        );
        // A timed-out launch is a Timeout row, with its screenshot and no
        // settle.
        let dev = FakeDevice {
            launches: Mutex::new(vec![
                Launched::Ran {
                    output: crate::NOTE_TIMED_OUT.into(),
                    exit: None,
                    timed_out: true,
                },
                Launched::NotStarted {
                    why: "in time".into(),
                    timed_out: true,
                },
            ]),
            ..FakeDevice::default()
        };
        let ups = collect(&dev, &plan(&[MAIN, LINK])).await;
        assert_eq!(results(&ups), [SweepResult::Timeout, SweepResult::Timeout]);
        let steps = dev.steps.lock().unwrap().clone();
        assert!(!steps.iter().any(|s| s == "settle"), "{steps:?}");
        assert_eq!(steps.iter().filter(|s| *s == "shot").count(), 2);
    }

    #[tokio::test]
    async fn stop_any_time() {
        let (_d, core, rx) = core();
        let dev = FakeDevice {
            hang_settle: true,
            ..FakeDevice::default()
        };
        let steps = dev.steps.clone();
        start_fake(&core, dev, &[MAIN, LINK]);
        assert!(core.sweeps.is_running(DEV));
        // A second sweep on the device is refused (the first goes on).
        let again = handle(&core, DEV, start_cmd(&[MAIN]));
        assert!(
            matches!(&again[..], [ToolUpdate::Failed(e)] if e.next_step == SWEEP_RUNNING),
            "{again:?}"
        );
        wait_for(&steps, "settle").await;
        let ups = handle(&core, DEV, SweepCommand::Stop(DEV.into()));
        assert!(matches!(
            &ups[..],
            [ToolUpdate::Sweep(SweepUpdate::Done { stopped: true })]
        ));
        assert!(!core.sweeps.is_running(DEV));
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Nothing more ran, and no row came.
        assert_eq!(
            steps.lock().unwrap().last().map(String::as_str),
            Some("settle")
        );
        assert!(sweep_events(&rx).is_empty());
        // Stop right after Start (nothing ran yet) works too; a Stop with no
        // sweep answers nothing.
        let dev = FakeDevice::default();
        let steps = dev.steps.clone();
        start_fake(&core, dev, &[MAIN]);
        assert_eq!(handle(&core, DEV, SweepCommand::Stop(DEV.into())).len(), 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(steps.lock().unwrap().is_empty());
        assert!(handle(&core, DEV, SweepCommand::Stop(DEV.into())).is_empty());
    }

    #[tokio::test]
    async fn sweep_runs_to_the_end_and_is_done() {
        let (_d, core, rx) = core();
        start_fake(&core, FakeDevice::default(), &[MAIN, LINK]);
        wait_ended(&core).await;
        let ups = sweep_events(&rx);
        assert_eq!(ups.len(), 3, "{ups:?}");
        assert_eq!(ups.last(), Some(&SweepUpdate::Done { stopped: false }));
    }

    #[tokio::test]
    async fn sweep_ends_on_device_stop_and_window_close() {
        let (_d, core, rx) = core();
        let hang = || FakeDevice {
            hang_settle: true,
            ..FakeDevice::default()
        };
        // The device is stopped (the command the app sends).
        let dev = hang();
        let steps = dev.steps.clone();
        start_fake(&core, dev, &[MAIN]);
        wait_for(&steps, "settle").await;
        crate::commands::handle(&core, Command::StopDevice(DEV.into()));
        assert!(!core.sweeps.is_running(DEV));
        assert!(sweep_events(&rx).contains(&SweepUpdate::Done { stopped: true }));
        // The device goes by itself.
        let dev = hang();
        let steps = dev.steps.clone();
        start_fake(&core, dev, &[MAIN]);
        wait_for(&steps, "settle").await;
        device_gone(&core, DEV);
        assert!(!core.sweeps.is_running(DEV));
        // The window closes.
        let dev = hang();
        let steps = dev.steps.clone();
        start_fake(&core, dev, &[MAIN]);
        wait_for(&steps, "settle").await;
        crate::commands::handle(&core, Command::CloseStream(DEV.into()));
        assert!(!core.sweeps.is_running(DEV));
        // Quit ends every sweep.
        start_fake(&core, hang(), &[MAIN]);
        quit(&core);
        assert!(!core.sweeps.is_running(DEV));
        // A start on a device that isn't running ends with the refusal.
        let _ = sweep_events(&rx);
        let ups = handle(&core, DEV, start_cmd(&[MAIN]));
        assert!(ups.is_empty(), "{ups:?}");
        wait_ended(&core).await;
        assert_eq!(sweep_events(&rx), [SweepUpdate::Done { stopped: true }]);
    }

    #[tokio::test]
    async fn core_keeps_no_png_after_sending() {
        let dev = FakeDevice::default();
        let ups = collect(&dev, &plan(&[MAIN, LINK])).await;
        // Each PNG is the one the device gave, moved into its row: the core
        // made no copy to keep.
        let sent: Vec<usize> = ups
            .iter()
            .filter_map(|u| match u {
                SweepUpdate::Row { png: Some(p), .. } => Some(p.as_ptr() as usize),
                _ => None,
            })
            .collect();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent, *dev.shots.lock().unwrap());
        // Debug shows lengths only.
        let s = format!("{:?}", ups[0]);
        assert!(s.contains("png_len: Some(12)"), "{s}");
        assert!(!s.contains("PNG") && !s.contains("Main"), "{s}");
        let r = format!("{:?}", SweepResult::Crashed("secret boom".into()));
        assert_eq!(r, "Crashed(11 bytes)");
        let r = format!("{:?}", SweepResult::Refused("Error: x".into()));
        assert_eq!(r, "Refused(8 bytes)");
        let c = format!("{:?}", start_cmd(&[MAIN, LINK]));
        assert!(!c.contains("example") && c.contains("activities: 2"), "{c}");
    }

    /// Secret-looking device text gets a hidden form, redacted over the
    /// whole text before the cut (so a cut never keeps part of a secret);
    /// the raw form stays for "Show secret text".
    #[tokio::test]
    async fn secret_text_hidden_before_any_cut() {
        const GHP: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"; // secret-scan:allow
        let pid = 4242;
        let crash = format!(
            "12-15 10:23:45.678  {SYS}  1851 I ActivityManager: Start proc {pid}:{PKG}/u0a190 for next-top-activity {{{PKG}/{MAIN}}}\n\
             12-15 10:23:46.120  {pid}  {pid} E AndroidRuntime: FATAL EXCEPTION: main\n\
             12-15 10:23:46.121  {pid}  {pid} E AndroidRuntime: Process: {PKG}, PID: {pid}\n\
             12-15 10:23:46.122  {pid}  {pid} E AndroidRuntime: java.lang.IllegalStateException: token={GHP}\n"
        );
        // The token starts 8 characters before the line's 512-character cut.
        let straddle = format!("Error: {} {GHP}", "x".repeat(REFUSAL_LINE - 16));
        let dev = FakeDevice {
            logs: Mutex::new(vec![crash]),
            launches: Mutex::new(vec![
                ok_launch(),
                Launched::Ran {
                    output: straddle,
                    exit: Some(1),
                    timed_out: false,
                },
                Launched::NotStarted {
                    why: format!("su: Authorization: Bearer {GHP}"),
                    timed_out: false,
                },
            ]),
            system_pid: Some(SYS),
            ..FakeDevice::default()
        };
        let ups = collect(&dev, &plan(&[MAIN, LINK, MAIN, LINK])).await;
        let rows: Vec<(SweepResult, Option<String>)> = ups
            .iter()
            .filter_map(|u| match u {
                SweepUpdate::Row { result, hidden, .. } => Some((result.clone(), hidden.clone())),
                SweepUpdate::Done { .. } => None,
            })
            .collect();
        // A crash: raw keeps the token, the hidden form masks it.
        let (SweepResult::Crashed(raw), Some(hidden)) = &rows[0] else {
            panic!("{rows:?}")
        };
        assert!(raw.contains(GHP));
        assert!(!hidden.contains("ghp_"), "{hidden}");
        assert!(hidden.contains("IllegalStateException"));
        // A refusal cut through the token: the raw cut keeps its start, the
        // hidden form (redacted first) keeps none of it.
        let (SweepResult::Refused(raw), Some(hidden)) = &rows[1] else {
            panic!("{rows:?}")
        };
        assert!(raw.ends_with("ghp_abcd"), "{raw}");
        assert!(
            !hidden.contains("ghp_") && !hidden.contains("abcd"),
            "{hidden}"
        );
        assert!(hidden.chars().count() <= REFUSAL_LINE);
        // A launch that never started.
        let (SweepResult::Refused(_), Some(hidden)) = &rows[2] else {
            panic!("{rows:?}")
        };
        assert!(!hidden.contains("ghp_"), "{hidden}");
        // Nothing secret: no hidden form.
        assert_eq!(rows[3], (SweepResult::Shown, None));
        // Debug never shows the text.
        assert!(ups.iter().all(|u| !format!("{u:?}").contains("ghp_")));
    }
}
