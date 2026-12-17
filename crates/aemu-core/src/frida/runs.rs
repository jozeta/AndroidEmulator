//! Injection runs: our own scripts run in an app with `frida-inject`
//! (`aemu-fi`) on a Research device, their events streamed back to the UI.
//!
//! A run's script is pushed to `<DEVICE_ROOT>/run/<id>.js` and made root's
//! own with mode 0600 (checked) inside the root-only 0700 tree before
//! `aemu-fi` reads it; it is removed again when the run ends, on every way
//! out (a device that went away has its files cleared at its next start).
//!
//! `aemu-fi`'s output is hostile (the target app shares its address space):
//! lines are capped by the adb stream, read at most
//! [`HOST_LINES_PER_SECOND`] a second (the rest counted as dropped), parsed
//! by `aemu-frida` into plain, capped text, and only then put into events.
//! Trace events go out in batches of at most [`BATCH_MAX`] every
//! [`BATCH_EVERY`].
//!
//! Every run ends when the user stops it, the app closes, Frida reports an
//! error before the script sent anything, its window closes, the device
//! stops, restarts or goes away, or the app quits. A stop kills the run's
//! process on the device (its pid file, asked again once when it names
//! another process right after a start) and always the local adb child.

use super::{
    SCRIPT_TIMEOUT, STOP_TIMEOUT, emit_view, ensure_on_device, forget_server, installed, script,
    start_server, stop_logged, supported,
};
use crate::Event;
use crate::state::{SharedCore, uerr};
use crate::tools::Target;
use aemu_adb::LineStream;
use aemu_frida::{
    DEVICE_ROOT, InjectLine, InjectTarget, Preset, RunId, ScriptEvent, StopOutcome, TraceEvent,
    inject_args, inject_refusal, parse_inject_line, parse_run_file, parse_stop, run_secure_args,
    run_stop_args, run_unlink_args,
};
use aemu_sdk::{FridaTool, UserError};
use std::sync::atomic::Ordering;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::oneshot;
use tokio::time::Instant;

/// Most runs active at once on one device.
pub const MAX_RUNS_PER_DEVICE: usize = 4;
/// Most output lines of one run read in a second; the rest are dropped and
/// counted.
pub const HOST_LINES_PER_SECOND: u32 = 500;
/// Most trace events in one [`RunUpdate::Trace`].
const BATCH_MAX: usize = 500;
/// How often trace events (and the drop count) go out.
const BATCH_EVERY: Duration = Duration::from_millis(100);
/// Ended runs kept in the view per device (the oldest go first).
const MAX_ENDED_KEPT: usize = 8;
/// The wait before a stop is asked again when the run's pid file named
/// another process (right after a start the wrapper may not have written it
/// yet, or is just turning into `aemu-fi`).
const FOREIGN_RETRY_WAIT: Duration = Duration::from_millis(300);
/// Whether a spawn needs our frida-server stopped first (and started again
/// once the run is up): set from live check 4.
const STOP_SERVER_FOR_SPAWN: bool = false;

const END_STOPPED: &str = "Stopped";
const END_APP_CLOSED: &str = "The app closed";
const END_DEVICE_STOPPED: &str = "The device stopped";
const COULDNT_START: &str = "Frida couldn't start";
/// Longest reason after [`COULDNT_START`] in an end text, in bytes.
const END_REASON_MAX: usize = 1024;

/// What a run injects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunKind {
    /// The pinning bypass.
    Unpin,
    /// API call traces of these presets.
    Trace(Vec<Preset>),
}

/// Where a run is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    Starting,
    Running,
    /// Ended: "Stopped", "The app closed", "Frida couldn't start: <error>"
    /// or "The device stopped".
    Ended(String),
}

/// What a run reported (`Event::FridaRun`). Every text is plain and capped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunUpdate {
    State(RunState),
    /// The unpin script's hooks: placed and not found.
    Unpin {
        hooked: Vec<String>,
        missing: Vec<String>,
    },
    /// A pinning check was bypassed.
    Hit {
        what: String,
        host: Option<String>,
    },
    /// Trace events, at most 500 per update and one update per 100 ms.
    Trace(Vec<TraceEvent>),
    /// The run's dropped events and lines so far (a total, not a step).
    Dropped(u64),
}

/// One injection run, as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunView {
    pub run: RunId,
    pub package: String,
    pub kind: RunKind,
    pub started: OffsetDateTime,
    pub state: RunState,
    pub hooked: Vec<String>,
    pub missing: Vec<String>,
    pub hits: u64,
    /// Trace events received.
    pub events: u64,
    /// Lines over the host's rate, events the script dropped over its own
    /// rate, and events past a full batch.
    pub dropped: u64,
}

/// Why a run ends, as its task learns it.
#[derive(Debug)]
pub(super) enum End {
    /// The user's stop: the task stops the device side itself.
    User,
    /// An exit hook (window, device stop, quit) that stops the device side
    /// itself; the text is the run's end.
    Hook(&'static str),
}

/// A run in the core's state.
pub(super) struct RunEntry {
    pub(super) view: RunView,
    /// Tells the run's task to end; taken when it is told. Dropped (the
    /// device's entry went away): the device stopped.
    stop: Option<oneshot::Sender<End>>,
}

impl RunEntry {
    pub(super) fn active(&self) -> bool {
        !matches!(self.view.state, RunState::Ended(_))
    }

    /// Tells the run's task to end, once.
    pub(super) fn tell(&mut self, end: End) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(end);
        }
    }
}

/// How a run's task ended.
enum Outcome {
    User,
    Hook(&'static str),
    /// The device's entry went away (the device exited, or came up anew).
    Gone,
    /// `aemu-fi` (the app) ended.
    Exited,
    /// Frida reported an error before the script sent anything.
    Failed(String),
}

impl Outcome {
    fn text(&self) -> String {
        match self {
            Outcome::User => END_STOPPED.to_owned(),
            Outcome::Hook(text) => (*text).to_owned(),
            Outcome::Gone => END_DEVICE_STOPPED.to_owned(),
            Outcome::Exited => END_APP_CLOSED.to_owned(),
            Outcome::Failed(why) => couldnt_start(why),
        }
    }

    /// The device side is ours to stop before the child is killed (an exit
    /// hook stops it itself, and a device that went away can't be asked).
    fn stops_device(&self) -> bool {
        matches!(self, Outcome::User | Outcome::Exited | Outcome::Failed(_))
    }
}

fn couldnt_start(why: &str) -> String {
    let plain = aemu_adb::sanitize_line(why.lines().next().unwrap_or_default(), false);
    let mut end = plain.len().min(END_REASON_MAX);
    while !plain.is_char_boundary(end) {
        end -= 1;
    }
    format!("{COULDNT_START}: {}", plain.get(..end).unwrap_or_default())
}

fn emit_update(core: &SharedCore, device: &str, run: RunId, update: RunUpdate) {
    core.emit(Event::FridaRun {
        device: device.to_owned(),
        run,
        update,
    });
}

/// Changes run `run` of `device` in the state, if it is still there.
fn with_run(core: &SharedCore, device: &str, run: RunId, f: impl FnOnce(&mut RunEntry)) {
    if let Some(r) = core
        .frida
        .devices()
        .get_mut(device)
        .and_then(|d| d.runs.iter_mut().find(|r| r.view.run == run))
    {
        f(r);
    }
}

/// Records a new run of `package` as Starting, within the limits; its id and
/// the receiver its task ends on.
fn reserve(
    core: &SharedCore,
    device: &str,
    package: &str,
    kind: RunKind,
) -> Result<(RunId, oneshot::Receiver<End>), UserError> {
    let mut devices = core.frida.devices();
    if core.frida.closing.load(Ordering::SeqCst) {
        return Err(uerr("The app is closing", "", ""));
    }
    let d = devices.entry(device.to_owned()).or_default();
    let active: Vec<&RunEntry> = d.runs.iter().filter(|r| r.active()).collect();
    if active.len() >= MAX_RUNS_PER_DEVICE {
        return Err(uerr(
            "Too many Frida runs",
            "Stop a run first.",
            format!("At most {MAX_RUNS_PER_DEVICE} runs at a time on one device"),
        ));
    }
    if active.iter().any(|r| r.view.package == package) {
        return Err(uerr(
            "This app already has a Frida run",
            "Stop that run first.",
            "",
        ));
    }
    let id = core
        .frida
        .next_run
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1)
        .max(1);
    let run = RunId(id);
    // The oldest ended runs make room.
    while d.runs.iter().filter(|r| !r.active()).count() >= MAX_ENDED_KEPT {
        match d.runs.iter().position(|r| !r.active()) {
            Some(i) => {
                d.runs.remove(i);
            }
            None => break,
        }
    }
    let (tx, rx) = oneshot::channel();
    d.runs.push(RunEntry {
        view: RunView {
            run,
            package: package.to_owned(),
            kind,
            started: OffsetDateTime::now_utc(),
            state: RunState::Starting,
            hooked: Vec::new(),
            missing: Vec::new(),
            hits: 0,
            events: 0,
            dropped: 0,
        },
        stop: Some(tx),
    });
    Ok((run, rx))
}

/// Starts `script` in `target` (an app of `package`) on the Research device
/// `device`: the script is pushed owner-only, then `aemu-fi` runs it, and a
/// task streams its events until the run ends. The run id is returned once
/// `aemu-fi` was started (or the run was ended by an exit hook meanwhile);
/// a run that couldn't start ends with "Frida couldn't start: …" and the
/// error is returned.
pub(crate) async fn start_run(
    core: &SharedCore,
    device: &str,
    package: String,
    target: InjectTarget,
    script: String,
    kind: RunKind,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    if !aemu_adb::valid_package_name(&package) {
        return Err(uerr(
            "Not a valid package name",
            "Check the app's package name.",
            "",
        ));
    }
    let (run, mut stop_rx) = reserve(core, device, &package, kind)?;
    emit_update(core, device, run, RunUpdate::State(RunState::Starting));
    emit_view(core, device).await;
    let prepared = prepare(core, device, run, &target, &script, &mut stop_rx).await;
    match prepared {
        Ok(Prepared::Started { t, stream, restart }) => {
            with_run(core, device, run, |r| {
                if r.view.state == RunState::Starting {
                    r.view.state = RunState::Running;
                }
            });
            emit_update(core, device, run, RunUpdate::State(RunState::Running));
            emit_view(core, device).await;
            let (c, d) = (core.clone(), device.to_owned());
            tokio::spawn(async move { run_task(c, d, run, t, stream, stop_rx, restart).await });
            Ok(run)
        }
        Ok(Prepared::Ended(outcome, t)) => {
            finish(core, device, run, outcome.text()).await;
            // The script may have been pushed after the hook's stop.
            if let Some(t) = t
                && !matches!(outcome, Outcome::Gone)
            {
                stop_run_on_device(&t, device, run).await;
            }
            Ok(run)
        }
        Err(failed) => {
            let (e, t) = *failed;
            // Whatever was pushed goes again (a stop with no pid file only
            // removes the run's files).
            if let Some(t) = t {
                stop_run_on_device(&t, device, run).await;
            }
            let why = if e.details.is_empty() {
                e.title.clone()
            } else {
                e.details.clone()
            };
            finish(core, device, run, couldnt_start(&why)).await;
            Err(e)
        }
    }
}

enum Prepared {
    Started {
        t: Target,
        stream: LineStream,
        restart: bool,
    },
    /// Ended before `aemu-fi` ran (stopped, or an exit hook); the target if
    /// the device was reached.
    Ended(Outcome, Option<Target>),
}

/// An end asked for while the run starts.
fn asked_to_end(stop_rx: &mut oneshot::Receiver<End>) -> Option<Outcome> {
    match stop_rx.try_recv() {
        Ok(End::User) => Some(Outcome::User),
        Ok(End::Hook(text)) => Some(Outcome::Hook(text)),
        Err(oneshot::error::TryRecvError::Closed) => Some(Outcome::Gone),
        Err(oneshot::error::TryRecvError::Empty) => None,
    }
}

fn start_failed(why: impl Into<String>) -> UserError {
    uerr(
        COULDNT_START,
        "Try again. If it keeps happening, restart the device.",
        why,
    )
}

/// Under the device's operation lock: the inject binary verified on the
/// device, the device's stale runs cleared, the script pushed and made
/// root's 0600, then `aemu-fi` started.
async fn prepare(
    core: &SharedCore,
    device: &str,
    run: RunId,
    target: &InjectTarget,
    js: &str,
    stop_rx: &mut oneshot::Receiver<End>,
) -> Result<Prepared, Box<(UserError, Option<Target>)>> {
    let lock = core.frida.op_lock(device);
    let _one = lock.lock().await;
    if let Some(o) = asked_to_end(stop_rx) {
        return Ok(Prepared::Ended(o, None));
    }
    let abi = supported(core, device).map_err(|e| Box::new((e, None)))?;
    ensure_on_device(core, device, FridaTool::Inject)
        .await
        .map_err(|e| Box::new((e, None)))?;
    let version = installed(core, abi)
        .await
        .map(|i| i.version)
        .ok_or_else(|| Box::new((super::not_installed(), None)))?;
    let t = crate::tools::target(core, device)
        .await
        .map_err(|e| Box::new((e, None)))?;
    // Before our files go there: what an earlier app run left is cleared
    // first, so that clean-up never stops this run.
    super::cleanup_if_due(core, device, &t).await;
    let args = match inject_args(&version, run, target) {
        Ok(a) => a,
        Err(e) => return Err(Box::new((start_failed(e.to_string()), Some(t)))),
    };
    if let Some(o) = asked_to_end(stop_rx) {
        return Ok(Prepared::Ended(o, Some(t)));
    }
    let name = format!("{}.js", run.0);
    if let Err(e) = t
        .adb
        .push_bytes(
            &t.serial,
            &name,
            js.as_bytes(),
            &format!("{DEVICE_ROOT}/run"),
        )
        .await
    {
        return Err(Box::new((start_failed(e.to_string()), Some(t))));
    }
    let secured = match script(&t, &run_secure_args(run), None, SCRIPT_TIMEOUT).await {
        Ok(out) => parse_run_file(&out),
        Err(e) => return Err(Box::new((e, Some(t)))),
    };
    if let Err(why) = secured {
        return Err(Box::new((start_failed(why), Some(t))));
    }
    if let Some(o) = asked_to_end(stop_rx) {
        return Ok(Prepared::Ended(o, Some(t)));
    }
    let restart = STOP_SERVER_FOR_SPAWN
        && matches!(target, InjectTarget::Spawn(_))
        && core
            .frida
            .devices()
            .get(device)
            .is_some_and(|d| d.server.is_some());
    if restart {
        stop_logged(&t, device).await;
        forget_server(core, device);
    }
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    match t.adb.shell_lines(&t.serial, &argv, false).await {
        Ok(stream) => Ok(Prepared::Started { t, stream, restart }),
        Err(e) => Err(Box::new((start_failed(e.to_string()), Some(t)))),
    }
}

/// One stop of `run` on the device; `None` when the device couldn't be
/// asked or answered something else.
async fn run_stop_once(t: &Target, device: &str, run: RunId) -> Option<StopOutcome> {
    match script(t, &run_stop_args(run), None, STOP_TIMEOUT).await {
        Ok(out) => {
            let outcome = parse_stop(&out);
            if outcome.is_none() {
                tracing::info!(
                    device,
                    run = run.0,
                    "a Frida run's stop printed something unexpected"
                );
            }
            outcome
        }
        Err(e) => {
            tracing::info!(device, run = run.0, details = %e.details, "a Frida run didn't stop");
            None
        }
    }
}

/// Stops `run` on the device by its pid file (its process killed, its files
/// removed). A pid file naming another process right after a start is asked
/// again once after [`FOREIGN_RETRY_WAIT`]; still foreign, the run's script
/// is removed and its pid file left for the next device-up clean-up.
pub(super) async fn stop_run_on_device(t: &Target, device: &str, run: RunId) {
    let mut outcome = run_stop_once(t, device, run).await;
    if outcome == Some(StopOutcome::Foreign) {
        tokio::time::sleep(FOREIGN_RETRY_WAIT).await;
        outcome = run_stop_once(t, device, run).await;
    }
    if outcome == Some(StopOutcome::Foreign) {
        tracing::info!(
            device,
            run = run.0,
            "a Frida run's pid file named another process; left alone"
        );
        match script(t, &run_unlink_args(run), None, SCRIPT_TIMEOUT).await {
            Ok(out) => {
                if parse_run_file(&out).is_err() {
                    tracing::info!(device, run = run.0, "a Frida run's script wasn't removed");
                }
            }
            Err(e) => {
                tracing::info!(device, run = run.0, details = %e.details, "a Frida run's script wasn't removed");
            }
        }
    }
}

/// Marks `run` ended with `text` (in the state, if still there) and says so.
async fn finish(core: &SharedCore, device: &str, run: RunId, text: String) {
    with_run(core, device, run, |r| {
        r.view.state = RunState::Ended(text.clone());
        r.stop = None;
    });
    emit_update(core, device, run, RunUpdate::State(RunState::Ended(text)));
    emit_view(core, device).await;
}

/// The user's stop of `run` on `device`: its task stops the device side and
/// the local child. A run that already ended is left as it is.
pub(super) fn stop_run(core: &SharedCore, device: &str, run: RunId) -> Result<(), UserError> {
    let mut devices = core.frida.devices();
    let entry = devices
        .get_mut(device)
        .and_then(|d| d.runs.iter_mut().find(|r| r.view.run == run));
    match entry {
        Some(r) => {
            r.tell(End::User);
            Ok(())
        }
        None => Err(uerr("That Frida run isn't known", "", "")),
    }
}

/// The run's output, read under the host's rate cap and batched.
struct Pump {
    window_start: Option<Instant>,
    in_window: u32,
    batch: Vec<TraceEvent>,
    events: u64,
    hits: u64,
    dropped: u64,
    dropped_sent: u64,
    /// Something of the run's totals changed since the last flush.
    dirty: bool,
    /// The script has sent an event (it runs).
    seen_event: bool,
}

impl Pump {
    fn new() -> Pump {
        Pump {
            window_start: None,
            in_window: 0,
            batch: Vec::new(),
            events: 0,
            hits: 0,
            dropped: 0,
            dropped_sent: 0,
            dirty: false,
            seen_event: false,
        }
    }

    fn drop_some(&mut self, n: u64) {
        self.dropped = self.dropped.saturating_add(n);
        self.dirty = true;
    }

    /// Whether a line read at `now` is within [`HOST_LINES_PER_SECOND`]
    /// (a fixed one-second window).
    fn admit(&mut self, now: Instant) -> bool {
        let fresh = self
            .window_start
            .is_none_or(|s| now.saturating_duration_since(s) >= Duration::from_secs(1));
        if fresh {
            self.window_start = Some(now);
            self.in_window = 0;
        }
        if self.in_window >= HOST_LINES_PER_SECOND {
            self.drop_some(1);
            return false;
        }
        self.in_window += 1;
        true
    }

    /// Handles one line; `Some` when it ends the run.
    fn line(&mut self, core: &SharedCore, device: &str, run: RunId, line: &str) -> Option<Outcome> {
        if !self.admit(Instant::now()) {
            return None;
        }
        if !self.seen_event
            && let Some(why) = inject_refusal(line)
        {
            return Some(Outcome::Failed(why.to_owned()));
        }
        match parse_inject_line(line) {
            InjectLine::Event(event) => {
                self.seen_event = true;
                self.event(core, device, run, event);
                None
            }
            // An error before the script sent anything: Frida couldn't
            // start it (spawn or attach failed, the script didn't load).
            InjectLine::Error(text) if !self.seen_event => Some(Outcome::Failed(text)),
            // Later errors and console text are not shown.
            InjectLine::Error(_) | InjectLine::Log(_) => None,
        }
    }

    fn event(&mut self, core: &SharedCore, device: &str, run: RunId, event: ScriptEvent) {
        match event {
            ScriptEvent::UnpinReady { hooked, missing } => {
                with_run(core, device, run, |r| {
                    r.view.hooked = hooked.clone();
                    r.view.missing = missing.clone();
                });
                emit_update(core, device, run, RunUpdate::Unpin { hooked, missing });
            }
            ScriptEvent::Hit { what, host } => {
                self.hits = self.hits.saturating_add(1);
                self.dirty = true;
                emit_update(core, device, run, RunUpdate::Hit { what, host });
            }
            ScriptEvent::Trace(e) => {
                if self.batch.len() < BATCH_MAX {
                    self.batch.push(e);
                    self.events = self.events.saturating_add(1);
                    self.dirty = true;
                } else {
                    self.drop_some(1);
                }
            }
            ScriptEvent::Dropped(n) => self.drop_some(n),
        }
    }

    /// Sends the batch and a changed drop count, and keeps the totals in the
    /// run's view.
    fn flush(&mut self, core: &SharedCore, device: &str, run: RunId) {
        if !self.batch.is_empty() {
            let batch = std::mem::take(&mut self.batch);
            emit_update(core, device, run, RunUpdate::Trace(batch));
        }
        if self.dropped != self.dropped_sent {
            self.dropped_sent = self.dropped;
            emit_update(core, device, run, RunUpdate::Dropped(self.dropped));
        }
        if self.dirty {
            self.dirty = false;
            let (events, hits, dropped) = (self.events, self.hits, self.dropped);
            with_run(core, device, run, |r| {
                r.view.events = events;
                r.view.hits = hits;
                r.view.dropped = dropped;
            });
        }
    }
}

/// Starts our server again after a spawn that needed it stopped.
fn restart_server(core: &SharedCore, device: &str) {
    let (c, d) = (core.clone(), device.to_owned());
    tokio::spawn(async move {
        if let Err(e) = start_server(&c, &d).await {
            c.device_error(&d, e);
        }
        emit_view(&c, &d).await;
    });
}

/// Reads one run's output until it ends, then stops what is ours to stop:
/// the device side (unless an exit hook does that, or the device is gone)
/// and always the local adb child.
async fn run_task(
    core: SharedCore,
    device: String,
    run: RunId,
    t: Target,
    mut stream: LineStream,
    mut stop_rx: oneshot::Receiver<End>,
    mut restart: bool,
) {
    let mut pump = Pump::new();
    let mut tick = tokio::time::interval(BATCH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let outcome = loop {
        tokio::select! {
            end = &mut stop_rx => break match end {
                Ok(End::User) => Outcome::User,
                Ok(End::Hook(text)) => Outcome::Hook(text),
                Err(_) => Outcome::Gone,
            },
            line = stream.next_line() => match line {
                Some(l) => {
                    if let Some(end) = pump.line(&core, &device, run, &l) {
                        break end;
                    }
                    if restart && pump.seen_event {
                        restart = false;
                        restart_server(&core, &device);
                    }
                }
                None => break Outcome::Exited,
            },
            _ = tick.tick() => pump.flush(&core, &device, run),
        }
    };
    pump.flush(&core, &device, run);
    if outcome.stops_device() {
        // The device's process first (by its pid file), then the child.
        stop_run_on_device(&t, &device, run).await;
        stream.kill().await;
        if restart {
            restart_server(&core, &device);
        }
        finish(&core, &device, run, outcome.text()).await;
        return;
    }
    stream.kill().await;
    finish(&core, &device, run, outcome.text()).await;
    if matches!(outcome, Outcome::Hook(_)) {
        // The hook stopped the device side already; once more, late, in
        // case its stop came before `aemu-fi` wrote its pid file.
        stop_run_on_device(&t, &device, run).await;
    }
}

/// The end text of runs ended by a window closing or quit.
pub(super) const HOOK_STOPPED: &str = END_STOPPED;
/// The end text of runs ended by their device stopping or restarting.
pub(super) const HOOK_DEVICE_STOPPED: &str = END_DEVICE_STOPPED;
