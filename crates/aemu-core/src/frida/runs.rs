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
//!
//! A custom script run (M6 decisions 4–6) packs the user's saved script,
//! read again and checked against the SHA-256 the consent dialog showed,
//! with one [`RunNonce`] made for the run; the nonce lives only in the
//! packed script and the run's [`Pump`], which reads every line with
//! `parse_script_line` and it. Its output (console lines, sends that are no
//! event of ours, errors) is kept per run, the last [`MAX_OUTPUT_LINES`],
//! and sent in batches like trace events; it is never logged and never
//! saved. Its first error before the runner's `ready` ends the run as
//! "[`SCRIPT_FAILED`]: …", and `aemu-fi` is stopped then.

use super::inspect::{Inspect, InspectMode, InspectUpdate};
use super::{
    SCRIPT_TIMEOUT, STOP_TIMEOUT, emit_view, ensure_on_device, forget_server, installed, script,
    start_server, stop_logged, supported,
};
use crate::Event;
use crate::state::{SharedCore, uerr};
use crate::tools::Target;
use aemu_adb::LineStream;
use aemu_frida::{
    BypassPart, DEVICE_ROOT, InjectLine, InjectTarget, InspectLine, OutputKind, Preset, RunId,
    RunNonce, ScriptEvent, ScriptLine, StopOutcome, TraceEvent, inject_args, inject_refusal,
    parse_inject_line, parse_inspect_line, parse_run_file, parse_script_line, parse_stop,
    run_secure_args, run_stop_args, run_unlink_args,
};
use aemu_sdk::{FridaTool, UserError};
use std::collections::VecDeque;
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
pub(super) const MAX_ENDED_KEPT: usize = 8;
/// The wait before a stop is asked again when the run's pid file named
/// another process (right after a start the wrapper may not have written it
/// yet, or is just turning into `aemu-fi`).
const FOREIGN_RETRY_WAIT: Duration = Duration::from_millis(300);
/// Whether a spawn needs our frida-server stopped first (and started again
/// once the run is up): set from live check 4.
///
/// If it is ever `true`, a spawn that fails after the server was stopped
/// starts the server again (see `prepare`); no test flips it, so that path
/// is only reviewed, not run.
const STOP_SERVER_FOR_SPAWN: bool = false;
/// How long a stopped run's output is still read for what `aemu-fi` writes
/// as it stops (see `drain_tail`).
const TAIL_DRAIN: Duration = Duration::from_secs(2);
/// How long a bypass waits for the run it replaces to end.
const REPLACE_WAIT: Duration = Duration::from_secs(5);

const END_STOPPED: &str = "Stopped";
const END_APP_CLOSED: &str = "The app closed";
const END_DEVICE_STOPPED: &str = "The device stopped";
/// A short run whose script said it was done.
const END_DONE: &str = "Done";
/// A run the host ended at its time limit (a memory search's).
pub(super) const END_TIMED_OUT: &str = "Stopped at its time limit";
/// How the end text of a run that couldn't start begins (the UI shows
/// such runs in red).
pub const COULDNT_START: &str = "Frida couldn't start";
/// Longest reason after [`COULDNT_START`] in an end text, in bytes.
const END_REASON_MAX: usize = 1024;
/// How the end text of a custom script run whose script threw before it
/// was ready begins ("The script failed: <error>").
pub const SCRIPT_FAILED: &str = "The script failed";
/// Output lines kept per custom script run (the oldest go first).
pub const MAX_OUTPUT_LINES: usize = 2_000;

/// One line of a custom script run's output: plain text of at most 4 KiB.
/// `Debug` shows its length only (a script's output can hold anything the
/// app holds); it is never logged and never saved.
#[derive(Clone, PartialEq, Eq)]
pub struct OutputLine {
    /// When the host read it, in milliseconds since the Unix epoch.
    pub at_ms: i64,
    pub kind: OutputKind,
    pub text: String,
}

impl std::fmt::Debug for OutputLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputLine")
            .field("at_ms", &self.at_ms)
            .field("kind", &self.kind)
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// What a run injects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunKind {
    /// Our bypass presets (in [`BypassPart::ALL`] order, each once): one
    /// run per app holds them all.
    Bypass(Vec<BypassPart>),
    /// API call traces of these presets.
    Trace(Vec<Preset>),
    /// The user's own script `name`, with these bypass parts packed in
    /// before it ("Also: …"). Never replaced by a bypass of its app.
    Script { name: String, also: Vec<BypassPart> },
    /// Calls of these methods (overload keys) with their values (D8.3),
    /// with the bypass parts `also`.
    Watch {
        methods: Vec<String>,
        also: Vec<BypassPart>,
    },
    /// Code the app loads at runtime, copied to this computer (D6.1).
    DexDump { also: Vec<BypassPart> },
    /// A short inspection (§9): it may run beside the app's long run and
    /// ends after its script is done.
    Inspect(Inspect),
}

impl RunKind {
    /// The bypass parts the run holds (none for a trace or an inspection).
    pub fn parts(&self) -> &[BypassPart] {
        match self {
            RunKind::Bypass(parts) => parts,
            RunKind::Script { also, .. }
            | RunKind::Watch { also, .. }
            | RunKind::DexDump { also } => also,
            RunKind::Trace(_) | RunKind::Inspect(_) => &[],
        }
    }

    /// Whether the run is a short one (§9): an Inspect, which may run
    /// beside the app's long run (Bypass, Trace, Script, Watch or DEX
    /// dump), at most one per app.
    pub fn is_short(&self) -> bool {
        matches!(self, RunKind::Inspect(_))
    }

    /// Whether the run bypasses certificate pinning (Unpin, alone or with
    /// other parts): the TLS rejections view follows such a run's outcome.
    pub fn unpins(&self) -> bool {
        self.parts().contains(&BypassPart::Unpin)
    }
}

/// `parts` each once, in [`BypassPart::ALL`] order.
fn chosen_parts(parts: &[BypassPart]) -> Vec<BypassPart> {
    BypassPart::ALL
        .into_iter()
        .filter(|p| parts.contains(p))
        .collect()
}

/// Where a run is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    Starting,
    Running,
    /// Ended: "Stopped", "The app closed", "Frida couldn't start: <error>",
    /// "The script failed: <error>" or "The device stopped".
    Ended(String),
}

/// What a run reported (`Event::FridaRun`). Every text is plain and capped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunUpdate {
    State(RunState),
    /// One bypass part's hooks: placed and not found (once per part of
    /// the run; `RunView` merges them).
    Hooks {
        part: BypassPart,
        hooked: Vec<String>,
        missing: Vec<String>,
    },
    /// A bypass hook did its work (a pinning check passed, root or the
    /// secure flag was hidden); `host` only for pinning checks that name one.
    Hit {
        what: String,
        host: Option<String>,
    },
    /// Trace events, at most 500 per update and one update per 100 ms.
    Trace(Vec<TraceEvent>),
    /// The run's dropped events and lines so far (a total, not a step).
    Dropped(u64),
    /// A script error after the first event: plain, capped, at most one a
    /// second (all are counted in `RunView::errors`). Bypass and trace runs
    /// only: a custom script's errors are its output.
    ScriptError(String),
    /// A custom script run's new output lines, at most 500 per update and
    /// one update per 100 ms (the run keeps the last [`MAX_OUTPUT_LINES`]:
    /// `CoreHandle::run_output`).
    Output(Vec<OutputLine>),
    /// What a Watch, DEX dump or Inspect run's handler found (counts; the
    /// values stay in the core's memory-only stores).
    Inspect(InspectUpdate),
}

/// One injection run, as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunView {
    pub run: RunId,
    pub package: String,
    pub kind: RunKind,
    /// When the run was reserved (before an old run's end and the
    /// force-stop).
    pub started: OffsetDateTime,
    /// When `aemu-fi` was started (for an Unpin: the spawn, after the old
    /// run ended and the app was force-stopped); `None` before. An Unpin's
    /// outcome counts connections from here (`unpin_outcome`'s `since`).
    pub spawned: Option<OffsetDateTime>,
    /// When the run ended; `None` while it is active. An Unpin's outcome
    /// counts connections only before it.
    pub ended: Option<OffsetDateTime>,
    pub state: RunState,
    /// The bypass parts that reported their hooks, in [`BypassPart::ALL`]
    /// order.
    pub ready_parts: Vec<BypassPart>,
    /// Every reported part's placed hooks, then its missing ones, in the
    /// order the reports came.
    pub hooked: Vec<String>,
    pub missing: Vec<String>,
    pub hits: u64,
    /// Trace events received.
    pub events: u64,
    /// Lines over the host's rate, events the script dropped over its own
    /// rate, and events past a full batch.
    pub dropped: u64,
    /// Lines cut at adb's line limit that looked like script output (also
    /// counted in `dropped`).
    pub too_long: u64,
    /// Script errors after the script's first event (a hook that threw);
    /// in a custom script run, every error line of its output.
    pub errors: u64,
    /// A custom script run's output lines so far (the run keeps the last
    /// [`MAX_OUTPUT_LINES`] of them).
    pub output_lines: u64,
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
    /// A custom script run's last [`MAX_OUTPUT_LINES`] output lines.
    output: VecDeque<OutputLine>,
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
pub(super) enum Outcome {
    User,
    Hook(&'static str),
    /// The device's entry went away (the device exited, or came up anew).
    Gone,
    /// `aemu-fi` (the app) ended.
    Exited,
    /// Frida reported an error before the script sent anything.
    Failed(String),
    /// A custom script threw before its runner sent `ready` (decision 5).
    ScriptFailed(String),
    /// A short run's script sent `done`.
    Done,
    /// The host's time limit of the run passed without its `done`.
    TimedOut,
}

impl Outcome {
    fn text(&self) -> String {
        match self {
            Outcome::TimedOut => END_TIMED_OUT.to_owned(),
            Outcome::User => END_STOPPED.to_owned(),
            Outcome::Hook(text) => (*text).to_owned(),
            Outcome::Gone => END_DEVICE_STOPPED.to_owned(),
            Outcome::Exited => END_APP_CLOSED.to_owned(),
            Outcome::Failed(why) => couldnt_start(why),
            Outcome::ScriptFailed(why) => ended_because(SCRIPT_FAILED, why),
            Outcome::Done => END_DONE.to_owned(),
        }
    }

    /// The device side is ours to stop before the child is killed (an exit
    /// hook stops it itself, and a device that went away can't be asked).
    fn stops_device(&self) -> bool {
        matches!(
            self,
            Outcome::User
                | Outcome::Exited
                | Outcome::Failed(_)
                | Outcome::ScriptFailed(_)
                | Outcome::Done
                | Outcome::TimedOut
        )
    }
}

fn couldnt_start(why: &str) -> String {
    ended_because(COULDNT_START, why)
}

/// "<start>: <first line of why>", plain and cut.
fn ended_because(start: &str, why: &str) -> String {
    let plain = aemu_adb::sanitize_line(why.lines().next().unwrap_or_default(), false);
    format!("{start}: {}", cut_bytes(&plain, END_REASON_MAX))
}

pub(super) fn emit_update(core: &SharedCore, device: &str, run: RunId, update: RunUpdate) {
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

/// Adds one part's hook report to `view`: its names after those of the
/// parts that reported before, and the part to `ready_parts`. Each part of
/// the run reports once; a second report of it, or one of a part the run
/// doesn't hold (the app shares the script's address space and may forge
/// sends), changes nothing. Whether it was added.
fn merge_hooks(
    view: &mut RunView,
    part: BypassPart,
    hooked: Vec<String>,
    missing: Vec<String>,
) -> bool {
    if !view.kind.parts().contains(&part) || view.ready_parts.contains(&part) {
        return false;
    }
    view.ready_parts.push(part);
    view.ready_parts = chosen_parts(&view.ready_parts);
    view.hooked.extend(hooked);
    view.missing.extend(missing);
    true
}

/// The most run ids one app run hands out.
const MAX_RUN_IDS: u64 = 1 << 32;

/// This app run's first run id: random, below 2^53 (an exact number in
/// JSON), so ids don't repeat across app runs and a file an earlier app run
/// left never names a run of this one. The clock is the fallback when the
/// random generator fails.
fn run_base(core: &SharedCore) -> u64 {
    *core.frida.run_base.get_or_init(|| {
        let mut b = [0u8; 8];
        let raw = match aws_lc_rs::rand::fill(&mut b) {
            Ok(()) => u64::from_le_bytes(b),
            Err(_) => OffsetDateTime::now_utc().unix_timestamp_nanos() as u64,
        };
        // Room for MAX_RUN_IDS ids above it, and never 0.
        (raw % ((1u64 << 53) - MAX_RUN_IDS)) + 1
    })
}

/// A new run id of this app run.
fn new_run_id(core: &SharedCore) -> Result<RunId, UserError> {
    let n = core.frida.next_run.fetch_add(1, Ordering::SeqCst);
    if n >= MAX_RUN_IDS {
        return Err(uerr(
            "Too many Frida runs in this session",
            "Restart the app.",
            "",
        ));
    }
    Ok(RunId(run_base(core) + n))
}

/// Whether `run` was handed out in this app run.
pub(super) fn is_own_run(core: &SharedCore, run: RunId) -> bool {
    let base = run_base(core);
    let handed = core.frida.next_run.load(Ordering::SeqCst).min(MAX_RUN_IDS);
    run.0 >= base && run.0 - base < handed
}

/// Records a new run of `package` as Starting, within the limits; its id,
/// the receiver its task ends on and the device's generation it belongs to.
///
/// With `replace` (a bypass) the active runs of `package` don't count and
/// don't refuse it: they are told to stop in the same step, so no second
/// bypass can reserve the app meanwhile, and a [`RunKind::Bypass`] becomes
/// the union of its parts and those of the app's run it replaces (a click
/// restarts the app with every part, decision 7). A run of the app that is
/// still Starting refuses, though, and so does an active Script run: a
/// script is never replaced silently (decision 6).
///
/// An app holds one long run and one short run (an Inspect, §9) at a time;
/// every active run counts toward [`MAX_RUNS_PER_DEVICE`].
pub(super) fn reserve(
    core: &SharedCore,
    device: &str,
    package: &str,
    kind: RunKind,
    replace: bool,
) -> Result<(RunId, oneshot::Receiver<End>, u64), UserError> {
    reserve_with(core, device, package, kind, replace, false)
}

/// [`reserve`] for a short run that spawns `package`: refused, under the
/// same lock, while any run of the app is active (answered with
/// [`spawn_busy`]), so no other spawn of the app can reserve in between.
pub(super) fn reserve_spawn(
    core: &SharedCore,
    device: &str,
    package: &str,
    kind: RunKind,
) -> Result<(RunId, oneshot::Receiver<End>, u64), UserError> {
    reserve_with(core, device, package, kind, false, true)
}

fn reserve_with(
    core: &SharedCore,
    device: &str,
    package: &str,
    mut kind: RunKind,
    replace: bool,
    spawn: bool,
) -> Result<(RunId, oneshot::Receiver<End>, u64), UserError> {
    let mut devices = core.frida.devices();
    if core.frida.closing.load(Ordering::SeqCst) {
        return Err(uerr("The app is closing", "", ""));
    }
    let d = devices.entry(device.to_owned()).or_default();
    if spawn
        && d.runs
            .iter()
            .any(|r| r.active() && r.view.package == package)
    {
        return Err(spawn_busy());
    }
    if replace {
        let of_app = || {
            d.runs
                .iter()
                .filter(|r| r.active() && r.view.package == package)
        };
        if of_app().any(|r| matches!(r.view.kind, RunKind::Script { .. })) {
            return Err(uerr(
                "A script runs in this app",
                "Stop the script first, or add the bypass to it.",
                "",
            ));
        }
        if of_app().any(|r| r.view.state == RunState::Starting) {
            let title = if kind.parts() == [BypassPart::Unpin] {
                "An Unpin for this app is already starting"
            } else {
                "A bypass for this app is already starting"
            };
            return Err(uerr(title, "Wait for it, or stop it first.", ""));
        }
        if let RunKind::Bypass(parts) = &kind {
            let mut union = parts.clone();
            for r in of_app() {
                union.extend_from_slice(r.view.kind.parts());
            }
            kind = RunKind::Bypass(chosen_parts(&union));
        }
    }
    let active: Vec<&RunEntry> = d
        .runs
        .iter()
        .filter(|r| r.active() && !(replace && r.view.package == package))
        .collect();
    if active.len() >= MAX_RUNS_PER_DEVICE {
        return Err(uerr(
            "Too many Frida runs",
            "Stop a run first.",
            format!("At most {MAX_RUNS_PER_DEVICE} runs at a time on one device"),
        ));
    }
    let short = kind.is_short();
    if active
        .iter()
        .any(|r| r.view.package == package && r.view.kind.is_short() == short)
    {
        return Err(if short {
            uerr(
                "An inspection already runs in this app",
                "Wait for it to end, or stop it first.",
                "",
            )
        } else {
            uerr(
                "This app already has a Frida run",
                "Stop that run first.",
                "",
            )
        });
    }
    let run = new_run_id(core)?;
    if replace {
        for r in d
            .runs
            .iter_mut()
            .filter(|r| r.active() && r.view.package == package)
        {
            r.tell(End::User);
        }
    }
    // The oldest ended runs make room, and a watch run's calls go with it.
    while d.runs.iter().filter(|r| !r.active()).count() >= MAX_ENDED_KEPT {
        match d.runs.iter().position(|r| !r.active()) {
            Some(i) => {
                let gone = d.runs.remove(i);
                d.watch.remove_run(gone.view.run);
                d.dumps.remove_run(gone.view.run);
                d.memory.remove_run(gone.view.run);
                d.keystore.remove_run(gone.view.run);
            }
            None => break,
        }
    }
    core.frida.note_run(device, package, kind.clone());
    let (tx, rx) = oneshot::channel();
    d.runs.push(RunEntry {
        view: RunView {
            run,
            package: package.to_owned(),
            kind,
            started: OffsetDateTime::now_utc(),
            spawned: None,
            ended: None,
            state: RunState::Starting,
            ready_parts: Vec::new(),
            hooked: Vec::new(),
            missing: Vec::new(),
            hits: 0,
            events: 0,
            dropped: 0,
            too_long: 0,
            errors: 0,
            output_lines: 0,
        },
        stop: Some(tx),
        output: VecDeque::new(),
    });
    Ok((run, rx, d.generation))
}

/// Run `run`'s kept output on `device`, oldest first (empty for an unknown
/// run).
pub(crate) fn run_output(core: &SharedCore, device: &str, run: RunId) -> Vec<OutputLine> {
    core.frida
        .devices()
        .get(device)
        .and_then(|d| d.runs.iter().find(|r| r.view.run == run))
        .map(|r| r.output.iter().cloned().collect())
        .unwrap_or_default()
}

/// Adds `batch` to `entry`'s kept output, the oldest lines going past
/// [`MAX_OUTPUT_LINES`].
fn keep_output(entry: &mut RunEntry, batch: &[OutputLine]) {
    let skip = batch.len().saturating_sub(MAX_OUTPUT_LINES);
    for line in batch.iter().skip(skip) {
        if entry.output.len() >= MAX_OUTPUT_LINES {
            entry.output.pop_front();
        }
        entry.output.push_back(line.clone());
    }
}

/// The active run of `package` on `device` that unpins (Unpin alone or in
/// a union): its id and spawn time (`None` until the app was spawned: an
/// outcome counts from there).
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no core reader since the outcome log was dropped; the UI reads RunView::spawned"
    )
)]
pub(crate) fn unpin_started(
    core: &SharedCore,
    device: &str,
    package: &str,
) -> Option<(RunId, OffsetDateTime)> {
    let devices = core.frida.devices();
    devices.get(device)?.runs.iter().find_map(|r| {
        if r.active() && r.view.kind.unpins() && r.view.package == package {
            Some((r.view.run, r.view.spawned?))
        } else {
            None
        }
    })
}

pub(super) fn check_package(package: &str) -> Result<(), UserError> {
    if aemu_adb::valid_package_name(package) {
        Ok(())
    } else {
        Err(uerr(
            "Not a valid package name",
            "Check the app's package name.",
            "",
        ))
    }
}

/// Refuses a package that isn't installed on the device.
pub(super) async fn check_installed(t: &Target, package: &str) -> Result<(), UserError> {
    let paths = t
        .adb
        .apk_paths(&t.serial, package)
        .await
        .map_err(|e| super::adb_failed("Couldn't check the app", e))?;
    if paths.is_empty() {
        return Err(uerr(
            "That app isn't installed",
            "Install it on this device first.",
            "",
        ));
    }
    Ok(())
}

/// Unpin and restart: [`bypass`] with [`BypassPart::Unpin`] added to the
/// app's bypass run, if it has one.
pub(crate) async fn unpin(
    core: &SharedCore,
    device: &str,
    package: String,
) -> Result<RunId, UserError> {
    bypass(core, device, package, vec![BypassPart::Unpin]).await
}

/// A bypass and restart (decisions 7 and 8): `package` must be installed;
/// the app's active run is stopped first (a trace or bypass run; a script
/// run refuses), the app is force-stopped, then it is spawned with the
/// union of `parts` and the parts of the bypass run it replaced, packed
/// into one script. Research devices only.
pub(crate) async fn bypass(
    core: &SharedCore,
    device: &str,
    package: String,
    parts: Vec<BypassPart>,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    check_package(&package)?;
    if parts.is_empty() {
        return Err(uerr(
            "Choose at least one bypass",
            "Pick what to bypass, then start again.",
            "",
        ));
    }
    let t = crate::tools::target(core, device).await?;
    check_installed(&t, &package).await?;
    // The slot first (this also tells a run of the app to stop, takes the
    // union of the parts, and refuses a second bypass of it or a script
    // run's app), then the old run's end, then the app's force-stop: a
    // refused or cancelled bypass never touches the app.
    let reserved = reserve(
        core,
        device,
        &package,
        RunKind::Bypass(chosen_parts(&parts)),
        true,
    )?;
    let script = match core.frida.devices().get(device).and_then(|d| {
        d.runs
            .iter()
            .find(|r| r.view.run == reserved.0)
            .map(|r| aemu_frida::bypass_bundle(r.view.kind.parts()))
    }) {
        Some(script) => script,
        // Gone already (the device's entry went): the end follows below.
        None => aemu_frida::bypass_bundle(&parts),
    };
    emit_update(
        core,
        device,
        reserved.0,
        RunUpdate::State(RunState::Starting),
    );
    emit_view(core, device).await;
    spawn_reserved(core, device, &t, reserved, package, Packed::ours(script)).await
}

/// Records API calls of `package` with the trace presets `presets`
/// (`RunKind::Trace`). With `spawn` the installed app is force-stopped and
/// spawned (reserved first, as Unpin: a refusal never touches the app);
/// otherwise Frida attaches to its running process (`pidof`). A Trace never
/// replaces another run of the app: it is refused while one is active.
pub(crate) async fn trace(
    core: &SharedCore,
    device: &str,
    package: String,
    presets: Vec<Preset>,
    spawn: bool,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    check_package(&package)?;
    let presets = crate::traces::chosen(&presets);
    if presets.is_empty() {
        return Err(uerr(
            "Choose at least one preset to trace",
            "Pick what to record, then start again.",
            "",
        ));
    }
    let script = Packed::ours(aemu_frida::trace_bundle(&presets));
    let kind = RunKind::Trace(presets);
    let t = crate::tools::target(core, device).await?;
    if !spawn {
        let pid = app_pid(&t, &package, AttachFor::Trace).await?;
        return start_run(core, device, package, InjectTarget::Pid(pid), script, kind).await;
    }
    check_installed(&t, &package).await?;
    let reserved = reserve(core, device, &package, kind, false)?;
    emit_update(
        core,
        device,
        reserved.0,
        RunUpdate::State(RunState::Starting),
    );
    emit_view(core, device).await;
    spawn_reserved(core, device, &t, reserved, package, script).await
}

/// What a run pushes: the packed script, and for a custom script run the
/// run's own nonce (made once, kept only here and then in the run's
/// [`Pump`]).
pub(crate) struct Packed {
    js: String,
    nonce: Option<RunNonce>,
    /// A Watch, DEX dump or Inspect run's reader (its own nonce inside).
    inspect: Option<InspectMode>,
}

impl Packed {
    /// One of our own scripts (a bypass or a trace): read with
    /// `parse_inject_line`.
    fn ours(js: String) -> Packed {
        Packed {
            js,
            nonce: None,
            inspect: None,
        }
    }

    /// An inspection run's script, read with `parse_inspect_line` and the
    /// nonce in `mode`.
    pub(super) fn inspect(js: String, mode: InspectMode) -> Packed {
        Packed {
            js,
            nonce: None,
            inspect: Some(mode),
        }
    }
}

/// What the user asked to run (`FridaCommand::RunScript`): the saved
/// script `name`, the SHA-256 of the text they confirmed, spawn or attach,
/// and the bypass parts packed in before it.
pub(crate) struct ScriptRequest {
    pub(crate) name: String,
    pub(crate) sha256: String,
    pub(crate) spawn: bool,
    pub(crate) also: Vec<BypassPart>,
}

/// Runs the user's saved script in `package` (decisions 4–6): the saved
/// file is read again and must have the SHA-256 the user confirmed; it is
/// packed with a new nonce of its own and `also`'s bypass parts. With
/// `spawn` the installed app is force-stopped and spawned (reserved first:
/// a refusal never touches the app); otherwise Frida attaches to its
/// running process. Never replaces another run of the app, and counts as
/// one of the device's runs. Research devices only.
pub(crate) async fn run_script(
    core: &SharedCore,
    device: &str,
    package: String,
    req: ScriptRequest,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    check_package(&package)?;
    if !crate::scripts::valid_store_name(&req.name) {
        return Err(uerr(
            "Not a valid script name",
            "Choose the script in the list again.",
            "",
        ));
    }
    let dir = core.paths.scripts.clone();
    let name = req.name.clone();
    let read = tokio::task::spawn_blocking(move || crate::scripts::read_for_run(&dir, &name))
        .await
        .map_err(|_| uerr("Couldn't read the script", "Try again.", ""))?;
    let (source, sha256) = match read {
        Ok(read) => read,
        Err(crate::ScriptStoreError::NotFound) => {
            return Err(uerr(
                "That script doesn't exist",
                "Save it first, then run it again.",
                "",
            ));
        }
        Err(e) => return Err(uerr("Couldn't read the script", e.to_string(), "")),
    };
    // The text the user confirmed (decision 4), compared without case.
    if !sha256.eq_ignore_ascii_case(req.sha256.trim()) {
        return Err(uerr(
            "The script changed after you confirmed it",
            "Review it and run it again.",
            "",
        ));
    }
    // One nonce per run: a failure refuses the run, never runs without one.
    let nonce = RunNonce::new_random()
        .map_err(|_| uerr("Couldn't prepare the script", "Try again.", ""))?;
    let also = chosen_parts(&req.also);
    let js = aemu_frida::script_bundle(&req.name, &source, &also, &nonce)
        .map_err(|e| uerr("Couldn't prepare the script", e.to_string(), ""))?;
    let script = Packed {
        js,
        nonce: Some(nonce),
        inspect: None,
    };
    let kind = RunKind::Script {
        name: req.name,
        also,
    };
    start_long(
        core,
        device,
        package,
        kind,
        script,
        req.spawn,
        AttachFor::Script,
    )
    .await
}

/// Starts the long run `kind` of `script` in `package`: with `spawn` the
/// installed app is force-stopped and spawned (reserved first: a refusal
/// never touches the app); otherwise Frida attaches to its running process
/// (`attach` says what to do when it can't). Never replaces another run of
/// the app.
pub(super) async fn start_long(
    core: &SharedCore,
    device: &str,
    package: String,
    kind: RunKind,
    script: Packed,
    spawn: bool,
    attach: AttachFor,
) -> Result<RunId, UserError> {
    let t = crate::tools::target(core, device).await?;
    if !spawn {
        let pid = app_pid(&t, &package, attach).await?;
        return start_run(core, device, package, InjectTarget::Pid(pid), script, kind).await;
    }
    check_installed(&t, &package).await?;
    let reserved = reserve(core, device, &package, kind, false)?;
    emit_update(
        core,
        device,
        reserved.0,
        RunUpdate::State(RunState::Starting),
    );
    emit_view(core, device).await;
    spawn_reserved(core, device, &t, reserved, package, script).await
}

/// The pid of `package`'s running process, from `pidof` (exactly one
/// process of that name; the output is the device's, so it is read
/// strictly).
pub(super) async fn app_pid(t: &Target, package: &str, run: AttachFor) -> Result<u32, UserError> {
    running_pid(t, package, run)
        .await?
        .ok_or_else(|| uerr("The app isn't running", run.not_running(), ""))
}

/// [`app_pid`], with `None` when no process has the app's name.
pub(super) async fn running_pid(
    t: &Target,
    package: &str,
    run: AttachFor,
) -> Result<Option<u32>, UserError> {
    let out = match t.adb.shell(&t.serial, &["pidof", package]).await {
        Ok(out) => out,
        // `pidof` exits with 1 when no process has the name.
        Err(aemu_adb::AdbError::Failed {
            code: Some(1),
            stderr,
        }) if stderr.is_empty() => return Ok(None),
        Err(e) => return Err(super::adb_failed("Couldn't check the app", e)),
    };
    let mut words = out.split_whitespace();
    let Some(first) = words.next() else {
        return Ok(None);
    };
    if words.next().is_some() {
        return Err(uerr(
            "The app runs in more than one process of that name",
            run.instead(),
            "",
        ));
    }
    match first.parse::<u32>() {
        Ok(pid) if pid > 0 && first.bytes().all(|b| b.is_ascii_digit()) => Ok(Some(pid)),
        _ => Err(uerr(
            "The app's process couldn't be found",
            run.unreadable(),
            "",
        )),
    }
}

/// What attaches to a running app, for the next step when it can't.
#[derive(Clone, Copy)]
pub(super) enum AttachFor {
    Trace,
    Script,
    Watch,
    DexDump,
    /// An attach-only inspection: there is no other way.
    Inspect,
}

impl AttachFor {
    /// The next step when the app isn't running.
    fn not_running(self) -> &'static str {
        match self {
            AttachFor::Trace => "Open the app first, or trace it from its start.",
            AttachFor::Script => "Open the app first, or start the script with the app instead.",
            AttachFor::Watch => "Open the app first, or watch it from its start.",
            AttachFor::DexDump => "Open the app first, or record it from its start.",
            AttachFor::Inspect => "Open the app first, then try again.",
        }
    }

    /// The next step when its process can't be read.
    fn unreadable(self) -> &'static str {
        match self {
            AttachFor::Trace => "Try again, or trace it from its start.",
            AttachFor::Script => "Try again, or start the script with the app instead.",
            AttachFor::Watch => "Try again, or watch it from its start.",
            AttachFor::DexDump => "Try again, or record it from its start.",
            AttachFor::Inspect => "Try again.",
        }
    }

    /// The next step when several processes have the app's name.
    fn instead(self) -> &'static str {
        match self {
            AttachFor::Trace => "Trace it from its start instead.",
            AttachFor::Script => "Start the script with the app instead.",
            AttachFor::Watch => "Watch it from its start instead.",
            AttachFor::DexDump => "Record it from its start instead.",
            AttachFor::Inspect => {
                "An inspection attaches to one process. Close the app's other processes, then \
                 try again."
            }
        }
    }
}

/// Why a short run can't spawn `package` now: another run of it is active
/// (it is starting it, or would be ended by the spawn's restart).
fn spawn_busy() -> UserError {
    uerr(
        "Another Frida run of this app is starting",
        "Wait for it, then try again.",
        "",
    )
}

/// Spawns `package` for the short run `kind` of `script` (the app isn't
/// running): never beside another run of the app.
pub(super) async fn spawn_short(
    core: &SharedCore,
    device: &str,
    t: &Target,
    package: String,
    script: Packed,
    kind: RunKind,
) -> Result<RunId, UserError> {
    let reserved = reserve_spawn(core, device, &package, kind)?;
    emit_update(
        core,
        device,
        reserved.0,
        RunUpdate::State(RunState::Starting),
    );
    emit_view(core, device).await;
    spawn_reserved(core, device, t, reserved, package, script).await
}

/// A run reserved (and announced) by [`reserve`]: its id, end receiver and
/// device generation.
type Reserved = (RunId, oneshot::Receiver<End>, u64);

/// After the reserve: waits for a replaced run of `package` to end, force-
/// stops the app, then spawns it with `script`. A cancel or a failure ends
/// the reserved run first.
pub(super) async fn spawn_reserved(
    core: &SharedCore,
    device: &str,
    t: &Target,
    reserved: Reserved,
    package: String,
    script: Packed,
) -> Result<RunId, UserError> {
    let (run, mut stop_rx, generation) = reserved;
    // The spawn restarts the app: an inspection of it (a short run, which
    // a long run's reserve allows beside it) ends now.
    if let Some(d) = core.frida.devices().get_mut(device) {
        for r in d.runs.iter_mut().filter(|r| {
            r.active() && r.view.package == package && r.view.run != run && r.view.kind.is_short()
        }) {
            r.tell(End::User);
        }
    }
    let deadline = Instant::now() + REPLACE_WAIT;
    loop {
        if let Some(o) = aborted(core, device, generation, &mut stop_rx) {
            finish(core, device, run, o.text()).await;
            return Ok(run);
        }
        if !other_active(core, device, &package, run) {
            break;
        }
        if Instant::now() >= deadline {
            finish(
                core,
                device,
                run,
                couldnt_start("the earlier run didn't stop"),
            )
            .await;
            return Err(uerr("The earlier Frida run didn't stop", "Try again.", ""));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // An old run (a Trace run too) was replaced, not refused. Our own
    // restart keeps the app's redirect (D21.6).
    crate::redirect::hold_for_restart(core, device, &package);
    if let Err(e) = t.adb.force_stop(&t.serial, &package).await {
        let e = super::adb_failed("Couldn't stop the app", e);
        finish(core, device, run, couldnt_start(&e.details)).await;
        return Err(e);
    }
    if let Some(o) = aborted(core, device, generation, &mut stop_rx) {
        finish(core, device, run, o.text()).await;
        return Ok(run);
    }
    start_reserved(
        core,
        device,
        run,
        stop_rx,
        InjectTarget::Spawn(package),
        script,
    )
    .await
}

/// Whether another run of `package` than `run` is still active.
fn other_active(core: &SharedCore, device: &str, package: &str, run: RunId) -> bool {
    core.frida.devices().get(device).is_some_and(|d| {
        d.runs
            .iter()
            .any(|r| r.active() && r.view.package == package && r.view.run != run)
    })
}

/// How a run that is still starting was ended meanwhile (an exit hook,
/// quit, or its device's generation going), if it was.
fn aborted(
    core: &SharedCore,
    device: &str,
    generation: u64,
    stop_rx: &mut oneshot::Receiver<End>,
) -> Option<Outcome> {
    asked_to_end(stop_rx).or_else(|| {
        super::cancelled(core, device, generation).then_some(Outcome::Hook(END_STOPPED))
    })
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
    script: Packed,
    kind: RunKind,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    check_package(&package)?;
    let (run, stop_rx, _) = reserve(core, device, &package, kind, false)?;
    emit_update(core, device, run, RunUpdate::State(RunState::Starting));
    emit_view(core, device).await;
    start_reserved(core, device, run, stop_rx, target, script).await
}

/// [`start_run`] for a run that was reserved already (and announced).
async fn start_reserved(
    core: &SharedCore,
    device: &str,
    run: RunId,
    mut stop_rx: oneshot::Receiver<End>,
    target: InjectTarget,
    script: Packed,
) -> Result<RunId, UserError> {
    let Packed { js, nonce, inspect } = script;
    let prepared = prepare(core, device, run, &target, &js, &mut stop_rx).await;
    drop(js);
    match prepared {
        Ok(Prepared::Started { t, stream, restart }) => {
            let mut trace = None;
            with_run(core, device, run, |r| {
                if r.view.state == RunState::Starting {
                    r.view.state = RunState::Running;
                }
                if let RunKind::Trace(presets) = &r.view.kind {
                    trace = Some((r.view.package.clone(), presets.clone(), r.view.started));
                }
            });
            // A trace run's store entry exists before its first event.
            if let Some((package, presets, started)) = trace {
                core.traces.begin(device, run, &package, &presets, started);
            }
            emit_update(core, device, run, RunUpdate::State(RunState::Running));
            emit_view(core, device).await;
            let (c, d) = (core.clone(), device.to_owned());
            let pump = match inspect {
                Some(mode) => Pump::inspect(mode),
                None => Pump::new(nonce),
            };
            tokio::spawn(
                async move { run_task(c, d, run, t, stream, stop_rx, restart, pump).await },
            );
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
    // first (a start refuses while that fails).
    if let Err(e) = super::cleanup_blocks(core, device, &t).await {
        return Err(Box::new((e, Some(t))));
    }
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
    // The spawn (or attach) time: an Unpin's outcome counts from here,
    // never the old process's connections before it.
    with_run(core, device, run, |r| {
        r.view.spawned = Some(OffsetDateTime::now_utc());
    });
    // Under a pty: on a pipe `aemu-fi` holds its output in 4 KiB blocks, so
    // an Unpin report or a quiet trace would only arrive at the stop.
    match t.adb.shell_lines_pty(&t.serial, &argv).await {
        Ok(stream) => Ok(Prepared::Started { t, stream, restart }),
        Err(e) => {
            // The server was stopped for this spawn: it comes back.
            if restart {
                restart_server(core, device);
            }
            Err(Box::new((start_failed(e.to_string()), Some(t))))
        }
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
pub(super) async fn finish(core: &SharedCore, device: &str, run: RunId, text: String) {
    with_run(core, device, run, |r| {
        r.view.ended.get_or_insert_with(OffsetDateTime::now_utc);
        r.view.state = RunState::Ended(text.clone());
        r.stop = None;
    });
    // A watch run's calls and state stay (memory only) until the run
    // leaves the run list, so the view's pull after the end still finds
    // the last batch flushed just before it (T15 fix round, option a).
    core.traces.end(device, run);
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

/// The end text of a run whose first output was a Frida error too long for
/// adb's line limit.
const ERROR_TOO_LONG: &str = "the error was too long to read";

/// A line of script output (JSON, so it starts with `{`) that adb cut at its
/// line limit: the stream keeps [`aemu_adb::MAX_LINE_BYTES`] bytes (at least
/// that many after lossy decoding) and appends `…`. A whole JSON line ends
/// in `}`, never in `…`.
fn is_cut_output(line: &str) -> bool {
    line.starts_with('{')
        && line.ends_with('…')
        && line.len() >= aemu_adb::MAX_LINE_BYTES + '…'.len_utf8()
}

/// A line of the run's pty without the control bytes at either end: the
/// `\r`s a pty puts before each line break (one that already ended in `\r`
/// gets two) and anything else it may add or echo. Controls inside a line
/// stay for the parsers, which make the text plain.
fn pty_line(line: &str) -> &str {
    line.trim_matches(|c: char| c.is_ascii_control())
}

/// `s` cut to at most `max` bytes, on a char boundary.
fn cut_bytes(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default()
}

/// The run's output, read under the host's rate cap and batched.
pub(super) struct Pump {
    window_start: Option<Instant>,
    in_window: u32,
    batch: Vec<TraceEvent>,
    events: u64,
    hits: u64,
    dropped: u64,
    dropped_sent: u64,
    too_long: u64,
    errors: u64,
    /// When the last `ScriptError` went out (at most one a second).
    error_sent: Option<Instant>,
    /// Something of the run's totals changed since the last flush.
    dirty: bool,
    /// The script has sent an event (it runs); in a custom script run, the
    /// runner's `ready` (the script was evaluated without a throw).
    seen_event: bool,
    /// The last plain line before the script sent anything, made plain and
    /// cut: frida-inject prints why it couldn't start (spawn, attach,
    /// script load) as plain text on stderr and exits.
    last_log: Option<String>,
    /// A custom script run's nonce: its lines are read with
    /// `parse_script_line` (`None`: our own scripts, `parse_inject_line`).
    /// Never shown, logged or put into an event.
    nonce: Option<RunNonce>,
    /// Output lines not sent yet (at most [`BATCH_MAX`]).
    output: Vec<OutputLine>,
    /// Output lines so far.
    output_lines: u64,
    /// A Watch, DEX dump or Inspect run's reader: its lines are read with
    /// `parse_inspect_line` and its nonce, its payloads go to its handler.
    inspect: Option<InspectMode>,
}

impl Pump {
    /// A DEX dump run's app and device folder (removed at its end).
    pub(super) fn dump_folder(&self) -> Option<(String, String)> {
        self.inspect.as_ref().and_then(InspectMode::dump_folder)
    }

    /// The host's time limit of the run, if it has one (a memory search's).
    pub(super) fn limit(&self) -> Option<Duration> {
        self.inspect.as_ref().and_then(InspectMode::limit)
    }

    /// The run's time limit passed: what its handler keeps says so.
    fn timed_out(&mut self) -> Outcome {
        if let Some(m) = self.inspect.as_mut() {
            m.on_timeout();
        }
        Outcome::TimedOut
    }

    /// The run ended: a handler that is still gathering (no `done` came)
    /// keeps what it has, Partial, and says so.
    fn end_inspect(&mut self, core: &SharedCore, device: &str, run: RunId, end: String) {
        let started = self.seen_event;
        if let Some(update) = self
            .inspect
            .as_mut()
            .and_then(|m| m.on_end(core, device, run, started, end))
        {
            emit_update(core, device, run, RunUpdate::Inspect(update));
        }
    }

    /// An inspection run's pump.
    pub(super) fn inspect(mode: InspectMode) -> Pump {
        let mut pump = Pump::new(None);
        pump.inspect = Some(mode);
        pump
    }

    fn new(nonce: Option<RunNonce>) -> Pump {
        Pump {
            inspect: None,
            nonce,
            output: Vec::new(),
            output_lines: 0,
            window_start: None,
            in_window: 0,
            batch: Vec::new(),
            events: 0,
            hits: 0,
            dropped: 0,
            dropped_sent: 0,
            too_long: 0,
            errors: 0,
            error_sent: None,
            dirty: false,
            seen_event: false,
            last_log: None,
        }
    }

    /// Whether `raw`, which didn't read as one of an inspection's events,
    /// was one of ours: JSON that doesn't parse (a payload a script sent
    /// broken) or a line carrying the run's nonce. A well-formed line
    /// without the nonce is someone else's and stays console text.
    fn unreadable_ours(&self, raw: &str) -> bool {
        let Some(mode) = &self.inspect else {
            return false;
        };
        raw.starts_with('{')
            && (raw.contains(mode.nonce.expose())
                || serde_json::from_str::<serde::de::IgnoredAny>(raw).is_err())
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
    pub(super) fn line(
        &mut self,
        core: &SharedCore,
        device: &str,
        run: RunId,
        line: &str,
    ) -> Option<Outcome> {
        let line = pty_line(line);
        // A custom script run admits only its output lines (in
        // `script_line`, after the parse): our own events and an error
        // before `ready` always pass the host's cap.
        // So does an inspection run (in `inspect_line`): its `ready`,
        // `done` and first error always pass.
        if self.nonce.is_none() && self.inspect.is_none() && !self.admit(Instant::now()) {
            return None;
        }
        if !self.seen_event
            && let Some(why) = inject_refusal(line)
        {
            return Some(Outcome::Failed(why.to_owned()));
        }
        // An inspection's event line longer than the parser reads (adb
        // cuts lines first, so this is a backstop): lost, and its handler
        // knows.
        let over_cap =
            self.inspect.is_some() && line.starts_with('{') && line.len() > aemu_frida::MAX_LINE;
        if over_cap || is_cut_output(line) {
            // Script output adb cut at its line limit: unreadable, counted.
            self.too_long = self.too_long.saturating_add(1);
            self.drop_some(1);
            if let Some(m) = self.inspect.as_mut() {
                m.on_lost(1);
            }
            if !self.seen_event && line.contains(r#""type":"error""#) {
                let why = ERROR_TOO_LONG.to_owned();
                return Some(if self.nonce.is_some() {
                    Outcome::ScriptFailed(why)
                } else {
                    Outcome::Failed(why)
                });
            }
            return None;
        }
        if let Some(nonce) = &self.nonce {
            let parsed = parse_script_line(line, nonce);
            return self.script_line(core, device, run, line, parsed);
        }
        if let Some(mode) = &self.inspect {
            let parsed = parse_inspect_line(line, &mode.nonce);
            return self.inspect_line(core, device, run, line, parsed);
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
            // Later errors (a hook that threw) are counted and shown at
            // most once a second; console text is not shown.
            InjectLine::Error(text) => {
                self.script_error(core, device, run, &text);
                None
            }
            InjectLine::Log(text) => {
                if !self.seen_event && !text.trim().is_empty() {
                    self.last_log = Some(cut_bytes(&text, aemu_frida::ERROR_MAX_BYTES).to_owned());
                }
                None
            }
        }
    }

    /// One line of a custom script run (decision 5): `ready` and the bypass
    /// parts' reports and hits as in a bypass run, anything else output.
    /// The first error before `ready` ends the run. Only output counts
    /// toward the host's cap: our own events (they carry the run's nonce,
    /// and `common.js` and the runner cap them) and the error that ends the
    /// run are never dropped.
    fn script_line(
        &mut self,
        core: &SharedCore,
        device: &str,
        run: RunId,
        raw: &str,
        parsed: ScriptLine,
    ) -> Option<Outcome> {
        match parsed {
            ScriptLine::Ready => self.seen_event = true,
            ScriptLine::Dropped(n) => self.drop_some(n),
            ScriptLine::Hooks {
                part,
                hooked,
                missing,
            } => self.event(
                core,
                device,
                run,
                ScriptEvent::HooksReady {
                    part,
                    hooked,
                    missing,
                },
            ),
            ScriptLine::Hit { what, host } => {
                self.event(core, device, run, ScriptEvent::Hit { what, host });
            }
            // The error that ends the run: never dropped.
            ScriptLine::Output {
                kind: OutputKind::Error,
                text,
            } if !self.seen_event => {
                self.errors = self.errors.saturating_add(1);
                let why = text.clone();
                self.output(OutputKind::Error, text);
                return Some(Outcome::ScriptFailed(why));
            }
            ScriptLine::Output { .. } if !self.admit(Instant::now()) => {}
            ScriptLine::Output {
                kind: OutputKind::Error,
                text,
            } => {
                self.errors = self.errors.saturating_add(1);
                self.output(OutputKind::Error, text);
            }
            ScriptLine::Output { kind, text } => {
                // frida-inject's own text (not JSON: the runner sends the
                // script's console lines as events) says why a run that
                // never got ready couldn't start.
                if !self.seen_event && !raw.starts_with('{') && !text.trim().is_empty() {
                    self.last_log = Some(cut_bytes(&text, aemu_frida::ERROR_MAX_BYTES).to_owned());
                }
                self.output(kind, text);
            }
        }
        None
    }

    /// One line of a Watch, DEX dump or Inspect run: payloads go to the
    /// kind's handler (never logged), the bypass parts' reports and hits
    /// as in a bypass run. A short run ends after its `done`; an error
    /// before the script sent anything means Frida couldn't start it.
    /// Payloads, later errors and console text count toward the host's
    /// cap; our other events don't. A line of ours (`raw`) that can't be
    /// read once the script has spoken is a lost result, counted.
    fn inspect_line(
        &mut self,
        core: &SharedCore,
        device: &str,
        run: RunId,
        raw: &str,
        parsed: InspectLine,
    ) -> Option<Outcome> {
        match parsed {
            InspectLine::Ready => self.seen_event = true,
            InspectLine::Done => {
                self.seen_event = true;
                // What the script gathered is kept now (a long run's
                // handler has nothing to keep at its done).
                if let Some(update) = self
                    .inspect
                    .as_mut()
                    .and_then(|m| m.on_done(core, device, run))
                {
                    emit_update(core, device, run, RunUpdate::Inspect(update));
                }
                if self.inspect.as_ref().is_some_and(|m| m.short) {
                    return Some(Outcome::Done);
                }
            }
            InspectLine::Dropped(n) => {
                self.seen_event = true;
                self.drop_some(n);
                if let Some(m) = self.inspect.as_mut() {
                    m.on_lost(n);
                }
            }
            InspectLine::Hooks {
                part,
                hooked,
                missing,
            } => {
                self.seen_event = true;
                self.event(
                    core,
                    device,
                    run,
                    ScriptEvent::HooksReady {
                        part,
                        hooked,
                        missing,
                    },
                );
            }
            InspectLine::Hit { what, host } => {
                self.seen_event = true;
                self.event(core, device, run, ScriptEvent::Hit { what, host });
            }
            InspectLine::Error(text) if !self.seen_event => return Some(Outcome::Failed(text)),
            InspectLine::Payload(value) => {
                if !self.admit(Instant::now()) {
                    // Its handler knows its result is incomplete.
                    if let Some(m) = self.inspect.as_mut() {
                        m.on_lost(1);
                    }
                    return None;
                }
                self.seen_event = true;
                self.events = self.events.saturating_add(1);
                self.dirty = true;
                if let Some(update) = self.inspect.as_mut().and_then(|m| m.on_payload(value)) {
                    emit_update(core, device, run, RunUpdate::Inspect(update));
                }
            }
            InspectLine::Console(_) if self.seen_event && self.unreadable_ours(raw) => {
                self.drop_some(1);
                if let Some(m) = self.inspect.as_mut() {
                    m.on_lost(1);
                }
            }
            _ if !self.admit(Instant::now()) => {}
            InspectLine::Error(text) => self.script_error(core, device, run, &text),
            // frida-inject's own text says why a run that never sent
            // anything couldn't start; later text is not shown.
            InspectLine::Console(text) => {
                if !self.seen_event && !text.trim().is_empty() {
                    self.last_log = Some(cut_bytes(&text, aemu_frida::ERROR_MAX_BYTES).to_owned());
                }
            }
        }
        None
    }

    /// Adds one output line to the batch (past [`BATCH_MAX`] it is dropped
    /// and counted).
    fn output(&mut self, kind: OutputKind, text: String) {
        if self.output.len() >= BATCH_MAX {
            self.drop_some(1);
            return;
        }
        let at_ms = (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
        self.output.push(OutputLine { at_ms, kind, text });
        self.output_lines = self.output_lines.saturating_add(1);
        self.dirty = true;
    }

    /// How a run whose output ended goes: Frida couldn't start it when the
    /// script never sent anything and frida-inject said why; otherwise the
    /// app closed.
    fn ended(&self) -> Outcome {
        match &self.last_log {
            Some(line) if !self.seen_event => Outcome::Failed(line.clone()),
            _ => Outcome::Exited,
        }
    }

    fn script_error(&mut self, core: &SharedCore, device: &str, run: RunId, text: &str) {
        self.errors = self.errors.saturating_add(1);
        self.dirty = true;
        let now = Instant::now();
        if self
            .error_sent
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1))
        {
            self.error_sent = Some(now);
            let plain = aemu_adb::sanitize_line(text, false);
            let text = cut_bytes(&plain, aemu_frida::ERROR_MAX_BYTES).to_owned();
            emit_update(core, device, run, RunUpdate::ScriptError(text));
        }
    }

    fn event(&mut self, core: &SharedCore, device: &str, run: RunId, event: ScriptEvent) {
        match event {
            ScriptEvent::HooksReady {
                part,
                hooked,
                missing,
            } => {
                let mut merged = false;
                with_run(core, device, run, |r| {
                    merged = merge_hooks(&mut r.view, part, hooked.clone(), missing.clone());
                });
                if !merged {
                    return;
                }
                emit_update(
                    core,
                    device,
                    run,
                    RunUpdate::Hooks {
                        part,
                        hooked,
                        missing,
                    },
                );
                // The view lists them too.
                let (c, d) = (core.clone(), device.to_owned());
                tokio::spawn(async move { emit_view(&c, &d).await });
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
            // The trace script loaded: `seen_event` is set, so later errors
            // are a hook's and don't end the run.
            ScriptEvent::Ready => {}
        }
    }

    /// Sends the batch and a changed drop count, and keeps the totals in the
    /// run's view.
    pub(super) fn flush(&mut self, core: &SharedCore, device: &str, run: RunId) {
        // A watch run's calls are kept first, so a pull after the update
        // finds them; its count is its calls, not its lines.
        if let Some(m) = self.inspect.as_mut() {
            if let Some(update) = m.on_flush(core, device, run) {
                emit_update(core, device, run, RunUpdate::Inspect(update));
            }
            if let Some(n) = m.results()
                && n != self.events
            {
                self.events = n;
                self.dirty = true;
            }
        }
        if !self.output.is_empty() {
            // Kept first, so a pull after the update finds the lines.
            let batch = std::mem::take(&mut self.output);
            let total = self.output_lines;
            with_run(core, device, run, |r| {
                keep_output(r, &batch);
                r.view.output_lines = total;
            });
            emit_update(core, device, run, RunUpdate::Output(batch));
        }
        if !self.batch.is_empty() {
            let batch = std::mem::take(&mut self.batch);
            core.traces.push(device, run, &batch);
            emit_update(core, device, run, RunUpdate::Trace(batch));
        }
        if self.dropped != self.dropped_sent {
            self.dropped_sent = self.dropped;
            core.traces.run_dropped(device, run, self.dropped);
            emit_update(core, device, run, RunUpdate::Dropped(self.dropped));
        }
        if self.dirty {
            self.dirty = false;
            let (events, hits, dropped) = (self.events, self.hits, self.dropped);
            let (too_long, errors) = (self.too_long, self.errors);
            let output_lines = self.output_lines;
            with_run(core, device, run, |r| {
                r.view.events = events;
                r.view.hits = hits;
                r.view.dropped = dropped;
                r.view.too_long = too_long;
                r.view.errors = errors;
                r.view.output_lines = output_lines;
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

/// After a run was told to stop: its output read on until it ends or
/// [`TAIL_DRAIN`] has passed, under the run's caps as before. `aemu-fi`
/// writes what it still holds when the stop's SIGTERM reaches it (an Unpin
/// report, a trace's last events). The run's end is already decided: a line
/// read here never changes it.
async fn drain_tail(
    pump: &mut Pump,
    core: &SharedCore,
    device: &str,
    run: RunId,
    stream: &mut LineStream,
) {
    let deadline = tokio::time::Instant::now() + TAIL_DRAIN;
    let mut tick = tokio::time::interval(BATCH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            line = tokio::time::timeout_at(deadline, stream.next_line()) => match line {
                Ok(Some(l)) => {
                    let _ = pump.line(core, device, run, &l);
                }
                // The output ended, or the time is up.
                Ok(None) | Err(_) => break,
            },
            _ = tick.tick() => pump.flush(core, device, run),
        }
    }
    pump.flush(core, device, run);
}

/// Reads one run's output until it ends, then stops what is ours to stop:
/// the device side (unless an exit hook does that, or the device is gone)
/// and always the local adb child. `pump` reads the lines (a custom script
/// run's holds its nonce).
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_task(
    core: SharedCore,
    device: String,
    run: RunId,
    t: Target,
    mut stream: LineStream,
    mut stop_rx: oneshot::Receiver<End>,
    mut restart: bool,
    mut pump: Pump,
) {
    let mut tick = tokio::time::interval(BATCH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // A run with a time limit (a memory search) ends at it even when its
    // script never says `done`.
    let deadline = pump.limit().map(|limit| Instant::now() + limit);
    let outcome = loop {
        tokio::select! {
            () = until(deadline) => break pump.timed_out(),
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
                None => break pump.ended(),
            },
            _ = tick.tick() => pump.flush(&core, &device, run),
        }
    };
    pump.flush(&core, &device, run);
    if outcome.stops_device() {
        // The device's process first (by its pid file), then what it wrote
        // as it stopped, then the child.
        stop_run_on_device(&t, &device, run).await;
        drain_tail(&mut pump, &core, &device, run, &mut stream).await;
        stream.kill().await;
        if restart {
            restart_server(&core, &device);
        }
        pump.end_inspect(&core, &device, run, outcome.text());
        finish(&core, &device, run, outcome.text()).await;
        end_dumps(&core, &device, run, &t, &pump).await;
        return;
    }
    // An exit hook stops the device side itself; a device that went away
    // has nothing more to say.
    if matches!(outcome, Outcome::Hook(_)) {
        drain_tail(&mut pump, &core, &device, run, &mut stream).await;
    }
    stream.kill().await;
    pump.end_inspect(&core, &device, run, outcome.text());
    finish(&core, &device, run, outcome.text()).await;
    if matches!(outcome, Outcome::Hook(_)) {
        // The hook stopped the device side already; once more, late, in
        // case its stop came before `aemu-fi` wrote its pid file.
        stop_run_on_device(&t, &device, run).await;
    }
    end_dumps(&core, &device, run, &t, &pump).await;
}

/// Waits until `deadline`; forever without one.
async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// A DEX dump run's device folder goes with the run (D6.3), once its
/// copies are done; other runs have none.
async fn end_dumps(core: &SharedCore, device: &str, run: RunId, t: &Target, pump: &Pump) {
    if let Some((package, dir)) = pump.dump_folder() {
        super::inspect::dump_run_ended(core, device, run, t, &package, &dir).await;
    }
}

/// The end text of runs ended by a window closing or quit.
pub(super) const HOOK_STOPPED: &str = END_STOPPED;
/// The end text of runs ended by their device stopping or restarting.
pub(super) const HOOK_DEVICE_STOPPED: &str = END_DEVICE_STOPPED;

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_frida::BypassPart;
    use aemu_platform::{AppPaths, ensure_private_dir};

    const DEV: &str = "research_1";
    const PKG: &str = "com.example.app";

    fn core() -> (tempfile::TempDir, SharedCore) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        ensure_private_dir(&paths.tmp).unwrap();
        let (core, _events) = crate::test_core(paths);
        (dir, core)
    }

    fn view(kind: RunKind) -> RunView {
        RunView {
            run: RunId(1),
            package: PKG.into(),
            kind,
            started: OffsetDateTime::UNIX_EPOCH,
            spawned: None,
            ended: None,
            state: RunState::Running,
            ready_parts: Vec::new(),
            hooked: Vec::new(),
            missing: Vec::new(),
            hits: 0,
            events: 0,
            dropped: 0,
            too_long: 0,
            errors: 0,
            output_lines: 0,
        }
    }

    /// Puts an active run of `kind` on `package` into the state; its end
    /// receiver tells whether it was told to stop.
    fn add_run(core: &SharedCore, package: &str, kind: RunKind) -> oneshot::Receiver<End> {
        let (tx, rx) = oneshot::channel();
        let mut v = view(kind);
        v.package = package.to_owned();
        v.run = new_run_id(core).unwrap();
        let mut devices = core.frida.devices();
        devices
            .entry(DEV.to_owned())
            .or_default()
            .runs
            .push(RunEntry {
                view: v,
                stop: Some(tx),
                output: VecDeque::new(),
            });
        rx
    }

    #[tokio::test]
    async fn bypass_refused_while_script_runs() {
        let (_dir, core) = core();
        let mut script_rx = add_run(
            &core,
            PKG,
            RunKind::Script {
                name: "probe".into(),
                also: vec![BypassPart::Unpin],
            },
        );
        for parts in [vec![BypassPart::Root], vec![BypassPart::Unpin]] {
            let Err(e) = reserve(&core, DEV, PKG, RunKind::Bypass(parts), true) else {
                panic!("a bypass replaced a script run")
            };
            assert_eq!(e.title, "A script runs in this app");
            assert_eq!(
                e.next_step,
                "Stop the script first, or add the bypass to it."
            );
        }
        // The script goes on: it was never told to stop, and no run was added.
        assert!(matches!(
            script_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(core.frida.devices().get(DEV).unwrap().runs.len(), 1);
        // Another app's bypass is not refused.
        assert!(
            reserve(
                &core,
                DEV,
                "com.example.other",
                RunKind::Bypass(vec![BypassPart::Root]),
                true
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn reserve_takes_the_union_of_the_bypass_it_replaces() {
        let (_dir, core) = core();
        let mut old = add_run(&core, PKG, RunKind::Bypass(vec![BypassPart::Screenshots]));
        let (run, _rx, _) = reserve(
            &core,
            DEV,
            PKG,
            RunKind::Bypass(vec![BypassPart::Unpin]),
            true,
        )
        .unwrap();
        assert!(matches!(old.try_recv(), Ok(End::User)));
        let devices = core.frida.devices();
        let r = devices
            .get(DEV)
            .unwrap()
            .runs
            .iter()
            .find(|r| r.view.run == run)
            .unwrap();
        assert_eq!(
            r.view.kind,
            RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Screenshots])
        );
    }

    #[test]
    fn hooks_reports_merge_per_part() {
        let mut v = view(RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Root]));
        assert!(merge_hooks(
            &mut v,
            BypassPart::Root,
            vec!["r1".into()],
            vec!["r2".into()]
        ));
        assert!(merge_hooks(
            &mut v,
            BypassPart::Unpin,
            vec!["u1".into()],
            vec![]
        ));
        // Each part reports once: a second report of it changes nothing.
        assert!(!merge_hooks(
            &mut v,
            BypassPart::Root,
            vec!["x".into()],
            vec!["y".into()]
        ));
        // A part the run doesn't hold is not this run's report.
        assert!(!merge_hooks(
            &mut v,
            BypassPart::Screenshots,
            vec!["s".into()],
            vec![]
        ));
        assert_eq!(v.ready_parts, [BypassPart::Unpin, BypassPart::Root]);
        assert_eq!(v.hooked, ["r1", "u1"]);
        assert_eq!(v.missing, ["r2"]);
        // A trace run holds no part; a script run holds its "also" parts.
        let mut t = view(RunKind::Trace(vec![Preset::Crypto]));
        assert!(!merge_hooks(
            &mut t,
            BypassPart::Unpin,
            vec!["u".into()],
            vec![]
        ));
        assert!(t.hooked.is_empty() && t.ready_parts.is_empty());
        let mut s = view(RunKind::Script {
            name: "probe".into(),
            also: vec![BypassPart::Screenshots],
        });
        assert!(merge_hooks(
            &mut s,
            BypassPart::Screenshots,
            vec!["s".into()],
            vec![]
        ));
        assert_eq!(s.ready_parts, [BypassPart::Screenshots]);
        // What each kind unpins and holds.
        assert!(RunKind::Bypass(vec![BypassPart::Root, BypassPart::Unpin]).unpins());
        assert!(!RunKind::Bypass(vec![BypassPart::Root]).unpins());
        assert!(!RunKind::Trace(vec![Preset::Crypto]).unpins());
        assert!(RunKind::Trace(vec![Preset::Crypto]).parts().is_empty());
        assert!(
            RunKind::Script {
                name: "p".into(),
                also: vec![BypassPart::Unpin]
            }
            .unpins()
        );
    }

    /// A core whose events are kept.
    fn core_rx() -> (
        tempfile::TempDir,
        SharedCore,
        std::sync::mpsc::Receiver<Event>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        ensure_private_dir(&paths.tmp).unwrap();
        let (core, events) = crate::test_core(paths);
        (dir, core, events)
    }

    /// One of our nonce-carrying events of a script run.
    fn ours(nonce: &RunNonce, body: &str) -> String {
        format!(
            r#"{{"type":"send","payload":{{"aemu":1,{body},"nonce":"{}"}}}}"#,
            nonce.expose()
        )
    }

    #[tokio::test]
    async fn host_cap_never_drops_ready_or_a_first_error() {
        let (_dir, core) = core();
        let _rx = add_run(
            &core,
            PKG,
            RunKind::Script {
                name: "probe".into(),
                also: vec![BypassPart::Root],
            },
        );
        let run = core.frida.devices().get(DEV).unwrap().runs[0].view.run;
        let cap = HOST_LINES_PER_SECOND as u64;
        // A flood of output fills the second before `ready` comes.
        let nonce = RunNonce::new_random().unwrap();
        let mut pump = Pump::new(Some(nonce.clone()));
        for n in 0..cap {
            assert!(pump.line(&core, DEV, run, &format!("flood {n}")).is_none());
        }
        assert!(pump.line(&core, DEV, run, "one too many").is_none());
        assert_eq!(pump.dropped, 1);
        // Our own events still pass in the same second, and don't count.
        assert!(
            pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"ready""#))
                .is_none()
        );
        assert!(pump.seen_event, "ready was dropped");
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"dropped","n":7"#));
        assert_eq!(pump.dropped, 8, "the script's own drop count was lost");
        pump.line(
            &core,
            DEV,
            run,
            &ours(
                &nonce,
                r#""kind":"hooks","part":"root","hooked":["a"],"missing":[]"#,
            ),
        );
        let v = core.frida.devices().get(DEV).unwrap().runs[0].view.clone();
        assert_eq!(
            v.ready_parts,
            [BypassPart::Root],
            "the hooks report was dropped"
        );
        // Output is still capped (and only output counted).
        pump.line(&core, DEV, run, "still too many");
        assert_eq!(pump.dropped, 9);
        assert_eq!(pump.output_lines, cap);

        // An error before `ready` ends the run even when the second is full.
        let nonce = RunNonce::new_random().unwrap();
        let mut pump = Pump::new(Some(nonce));
        for n in 0..cap + 5 {
            pump.line(&core, DEV, run, &format!("flood {n}"));
        }
        let ended = pump.line(
            &core,
            DEV,
            run,
            r#"{"type":"error","description":"ReferenceError: boom"}"#,
        );
        assert!(
            matches!(&ended, Some(Outcome::ScriptFailed(t)) if t == "ReferenceError: boom"),
            "the first error was dropped or didn't end the run"
        );
    }

    #[tokio::test]
    async fn output_kept_last_2000_and_batched() {
        assert_eq!(MAX_OUTPUT_LINES, 2000);
        let (_dir, core, events) = core_rx();
        let _rx = add_run(
            &core,
            PKG,
            RunKind::Script {
                name: "probe".into(),
                also: Vec::new(),
            },
        );
        let run = core.frida.devices().get(DEV).unwrap().runs[0].view.run;
        let nonce = aemu_frida::RunNonce::new_random().unwrap();
        let mut pump = Pump::new(Some(nonce.clone()));
        let ready = format!(
            r#"{{"type":"send","payload":{{"aemu":1,"kind":"ready","nonce":"{}"}}}}"#,
            nonce.expose()
        );
        assert!(pump.line(&core, DEV, run, &ready).is_none());
        // 2 500 lines, 500 a "second" (each flush is one batch).
        for chunk in 0..5 {
            pump.window_start = None;
            for n in 0..500 {
                let line = format!("line {}", chunk * 500 + n);
                assert!(pump.line(&core, DEV, run, &line).is_none());
            }
            pump.flush(&core, DEV, run);
        }
        let out = run_output(&core, DEV, run);
        assert_eq!(out.len(), MAX_OUTPUT_LINES);
        assert_eq!(out[0].text, "line 500");
        assert_eq!(out[MAX_OUTPUT_LINES - 1].text, "line 2499");
        assert!(
            out.iter()
                .all(|l| l.kind == aemu_frida::OutputKind::Console)
        );
        let v = core.frida.devices().get(DEV).unwrap().runs[0].view.clone();
        assert_eq!((v.output_lines, v.dropped), (2500, 0));
        // Each batch is one update of at most 500 lines.
        let batches: Vec<usize> = events
            .try_iter()
            .filter_map(|e| match e {
                Event::FridaRun {
                    update: RunUpdate::Output(lines),
                    ..
                } => Some(lines.len()),
                _ => None,
            })
            .collect();
        assert_eq!(batches, [500; 5]);
        // A batch is full at 500: lines past it before the next flush are
        // dropped and counted.
        pump.window_start = None;
        for n in 0..500 {
            pump.line(&core, DEV, run, &format!("again {n}"));
        }
        pump.window_start = None;
        for n in 0..10 {
            pump.line(&core, DEV, run, &format!("over {n}"));
        }
        pump.flush(&core, DEV, run);
        let v = core.frida.devices().get(DEV).unwrap().runs[0].view.clone();
        assert_eq!((v.output_lines, v.dropped), (3000, 10));
        let out = run_output(&core, DEV, run);
        assert_eq!(out.len(), MAX_OUTPUT_LINES);
        assert_eq!(out[MAX_OUTPUT_LINES - 1].text, "again 499");
        // A line's Debug shows its length only.
        assert!(!format!("{:?}", out[0]).contains("again"));
        // An unknown run has no output.
        assert!(run_output(&core, DEV, RunId(7)).is_empty());
        assert!(run_output(&core, "other", run).is_empty());
    }

    #[tokio::test]
    async fn unpin_started_finds_unpin_in_a_union() {
        let (_dir, core) = core();
        let _root = add_run(&core, PKG, RunKind::Bypass(vec![BypassPart::Root]));
        assert_eq!(unpin_started(&core, DEV, PKG), None);
        let _both = add_run(
            &core,
            "com.example.both",
            RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Root]),
        );
        let at = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(5);
        if let Some(r) = core.frida.devices().get_mut(DEV).and_then(|d| {
            d.runs
                .iter_mut()
                .find(|r| r.view.package == "com.example.both")
        }) {
            r.view.spawned = Some(at);
        }
        assert_eq!(
            unpin_started(&core, DEV, "com.example.both").map(|(_, t)| t),
            Some(at)
        );
    }

    fn watch() -> RunKind {
        RunKind::Watch {
            methods: vec![],
            also: vec![],
        }
    }

    /// Final review item 13: a short run that spawns its app checks for
    /// another run of the app under the same lock as its reserve, so a
    /// long spawn can't slip in between.
    #[tokio::test]
    async fn a_spawning_short_run_reserves_only_when_no_run_of_the_app_is_active() {
        let (_d, core) = core();
        let _w = add_run(&core, PKG, watch());
        let Err(e) = reserve_spawn(&core, DEV, PKG, RunKind::Inspect(Inspect::Keystore)) else {
            panic!("a spawn beside the app's run was reserved")
        };
        assert_eq!(e.title, "Another Frida run of this app is starting");
        assert!(
            reserve_spawn(
                &core,
                DEV,
                "com.example.other",
                RunKind::Inspect(Inspect::Keystore)
            )
            .is_ok()
        );
        // The spawn reserved first: the next spawn of that app is refused.
        let Err(e) = reserve_spawn(
            &core,
            DEV,
            "com.example.other",
            RunKind::Inspect(Inspect::Memory),
        ) else {
            panic!("two spawns of one app")
        };
        assert_eq!(e.title, "Another Frida run of this app is starting");
    }

    #[tokio::test]
    async fn inspect_runs_beside_a_long_run_but_one_per_app() {
        let (_d, core) = core();
        let _w = add_run(&core, PKG, watch());
        assert!(reserve(&core, DEV, PKG, RunKind::Inspect(Inspect::Classes), false).is_ok());
        let Err(e) = reserve(&core, DEV, PKG, RunKind::Inspect(Inspect::Keystore), false) else {
            panic!("a second inspection of one app was reserved")
        };
        assert_eq!(e.title, "An inspection already runs in this app");
        // Another app's inspection is not refused.
        assert!(
            reserve(
                &core,
                DEV,
                "com.example.other",
                RunKind::Inspect(Inspect::Memory),
                false
            )
            .is_ok()
        );
        assert!(RunKind::Inspect(Inspect::Classes).is_short());
        for long in [
            watch(),
            RunKind::DexDump { also: vec![] },
            RunKind::Trace(vec![Preset::Crypto]),
            RunKind::Bypass(vec![BypassPart::Unpin]),
            RunKind::Script {
                name: "p".into(),
                also: vec![],
            },
        ] {
            assert!(!long.is_short(), "{long:?}");
        }
    }

    #[tokio::test]
    async fn long_runs_keep_one_per_app() {
        let (_d, core) = core();
        let _w = add_run(&core, PKG, watch());
        for kind in [
            RunKind::DexDump { also: vec![] },
            watch(),
            RunKind::Trace(vec![Preset::Crypto]),
            RunKind::Script {
                name: "p".into(),
                also: vec![],
            },
        ] {
            let Err(e) = reserve(&core, DEV, PKG, kind.clone(), false) else {
                panic!("{kind:?} was reserved beside a watch run")
            };
            assert_eq!(e.title, "This app already has a Frida run");
        }
        // An inspection alone doesn't hold the app's long slot.
        let (_d2, core) = self::core();
        let _i = add_run(&core, PKG, RunKind::Inspect(Inspect::Classes));
        assert!(reserve(&core, DEV, PKG, RunKind::DexDump { also: vec![] }, false).is_ok());
        // Watch and DEX dump runs hold their "also" parts.
        let w = RunKind::Watch {
            methods: vec!["a".into()],
            also: vec![BypassPart::Unpin],
        };
        assert_eq!(w.parts(), [BypassPart::Unpin]);
        assert!(w.unpins());
        assert_eq!(
            RunKind::DexDump {
                also: vec![BypassPart::Root]
            }
            .parts(),
            [BypassPart::Root]
        );
        assert!(RunKind::Inspect(Inspect::Memory).parts().is_empty());
    }

    #[tokio::test]
    async fn fifth_run_on_device_refused() {
        let (_d, core) = core();
        let _a = add_run(&core, "com.a", watch());
        let _b = add_run(&core, "com.a", RunKind::Inspect(Inspect::Classes));
        let _c = add_run(&core, "com.c", RunKind::Trace(vec![Preset::Crypto]));
        let _e = add_run(&core, "com.e", RunKind::Inspect(Inspect::Memory));
        for kind in [
            RunKind::Inspect(Inspect::Keystore),
            RunKind::DexDump { also: vec![] },
            RunKind::Bypass(vec![BypassPart::Unpin]),
        ] {
            let replace = matches!(kind, RunKind::Bypass(_));
            let Err(e) = reserve(&core, DEV, "com.f", kind.clone(), replace) else {
                panic!("a fifth run ({kind:?}) was reserved")
            };
            assert_eq!(e.title, "Too many Frida runs");
        }
    }

    /// An inspection run's pump with its nonce.
    fn inspect_pump(kind: RunKind) -> (Pump, RunNonce) {
        let nonce = RunNonce::new_random().unwrap();
        let mode = InspectMode::for_run(&kind, nonce.clone()).unwrap();
        (Pump::inspect(mode), nonce)
    }

    #[tokio::test]
    async fn short_run_ends_after_done() {
        let (_dir, core) = core();
        let _rx = add_run(&core, PKG, RunKind::Inspect(Inspect::Classes));
        let run = core.frida.devices().get(DEV).unwrap().runs[0].view.run;
        let (mut pump, nonce) = inspect_pump(RunKind::Inspect(Inspect::Classes));
        assert!(
            pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"ready""#))
                .is_none()
        );
        assert!(pump.seen_event);
        let payload = ours(&nonce, r#""kind":"payload","data":{"c":"a.B"}"#);
        assert!(pump.line(&core, DEV, run, &payload).is_none());
        assert_eq!(pump.events, 1);
        // A forged done (no nonce) is console text and ends nothing.
        let forged = r#"{"type":"send","payload":{"aemu":1,"kind":"done"}}"#;
        assert!(pump.line(&core, DEV, run, forged).is_none());
        let ended = pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#));
        assert!(
            matches!(ended, Some(Outcome::Done)),
            "done didn't end the run"
        );
        assert_eq!(Outcome::Done.text(), "Done");
        assert!(Outcome::Done.stops_device());
        // A long run's done ends nothing.
        let (mut pump, nonce) = inspect_pump(watch());
        assert!(
            pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#))
                .is_none()
        );
        // An error before the script sent anything: Frida couldn't start it.
        let (mut pump, _) = inspect_pump(RunKind::Inspect(Inspect::Memory));
        let ended = pump.line(
            &core,
            DEV,
            run,
            r#"{"type":"error","description":"unable to attach"}"#,
        );
        assert!(matches!(&ended, Some(Outcome::Failed(t)) if t == "unable to attach"));
        // Only inspection kinds get a mode.
        let n = RunNonce::new_random().unwrap();
        assert!(InspectMode::for_run(&RunKind::Trace(vec![Preset::Crypto]), n.clone()).is_none());
        assert!(InspectMode::for_run(&RunKind::DexDump { also: vec![] }, n).is_some());
    }

    #[tokio::test]
    async fn host_lines_per_second_still_applies() {
        let (_dir, core) = core();
        let _rx = add_run(&core, PKG, RunKind::Inspect(Inspect::Memory));
        let run = core.frida.devices().get(DEV).unwrap().runs[0].view.run;
        let (mut pump, nonce) = inspect_pump(RunKind::Inspect(Inspect::Memory));
        let cap = u64::from(HOST_LINES_PER_SECOND);
        let payload = ours(&nonce, r#""kind":"payload","data":{"hit":1}"#);
        for _ in 0..cap {
            assert!(pump.line(&core, DEV, run, &payload).is_none());
        }
        assert_eq!((pump.events, pump.dropped), (cap, 0));
        assert!(pump.line(&core, DEV, run, &payload).is_none());
        assert!(pump.line(&core, DEV, run, "console text").is_none());
        assert_eq!((pump.events, pump.dropped), (cap, 2));
        // The script's own drop count adds up, and done still ends the run
        // in the full second.
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"dropped","n":5"#));
        assert_eq!(pump.dropped, 7);
        let ended = pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#));
        assert!(matches!(ended, Some(Outcome::Done)));
    }
}
