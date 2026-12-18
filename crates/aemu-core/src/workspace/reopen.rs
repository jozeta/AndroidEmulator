//! Running a reopen (decision 5): the plan is made again from the current
//! facts, and only the steps the user ticked that the fresh plan still
//! allows run, in the plan's order. A step that fails makes the device
//! steps after it skip, with the reason; the saved traffic is still shown.
//!
//! With a device, the workspace is linked to it before the first step (so
//! Save works at once). Nothing here turns on the Match & Replace switch,
//! Intercept or Remove HSTS.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aemu_sdk::UserError;

use super::plan::workspace_identity;
use super::{
    FreshPlan, ReopenPlan, StepKind, WorkspaceError, WorkspaceId, WorkspaceManifest,
    WorkspaceScripts, blocking, emit_list, fresh_plan, install_step_for, parse_id, werr,
};
use crate::state::SharedCore;
use crate::{Event, RunState};

/// The title of a reopen that couldn't run (`Event::WorkspaceReopenEnded`).
pub const REOPEN_FAILED: &str = "Couldn't open the workspace";
/// The title of a plan that couldn't be made (`Event::WorkspacePlan`).
pub const REOPEN_PLAN_FAILED: &str = "Couldn't prepare to open the workspace";

/// Says `Event::WorkspaceReopenEnded` for one reopen: with its outcome
/// through [`ReopenEnd::finish`], or as a failure when dropped unfinished
/// (the run stopped, e.g. by a panic), so the dialog never waits forever.
pub(crate) struct ReopenEnd<'a> {
    core: &'a SharedCore,
    id: String,
    done: bool,
}

impl<'a> ReopenEnd<'a> {
    pub(crate) fn new(core: &'a SharedCore, id: &str) -> ReopenEnd<'a> {
        ReopenEnd {
            core,
            id: id.to_owned(),
            done: false,
        }
    }

    pub(crate) fn finish(mut self, error: Option<UserError>) {
        self.done = true;
        self.core.emit(Event::WorkspaceReopenEnded {
            id: std::mem::take(&mut self.id),
            error,
        });
    }
}

impl Drop for ReopenEnd<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.core.emit(Event::WorkspaceReopenEnded {
                id: std::mem::take(&mut self.id),
                error: Some(crate::state::uerr(
                    REOPEN_FAILED,
                    "Opening the workspace stopped unexpectedly; open it again.",
                    "",
                )),
            });
        }
    }
}

/// How long a reopen waits for the device to run after its Boot step.
pub const REOPEN_BOOT_LIMIT: Duration = Duration::from_secs(180);
/// How often the Boot step looks at the device's state.
const BOOT_POLL: Duration = Duration::from_millis(250);

/// How a step of a reopen went (`Event::WorkspaceStep`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepState {
    Running,
    Done,
    /// Not run, with the reason.
    Skipped(String),
    /// Run and failed, with the reason.
    Failed(String),
}

/// A ticked step that the fresh plan no longer has.
pub(crate) const STEP_GONE: &str =
    "This step no longer applies; open the workspace again to see what it would do";
/// A ticked CA install whose identity isn't the one the fresh plan names.
pub(crate) const CA_CHANGED: &str =
    "The certificate this step would install has changed; open the workspace again to see it";
/// A device step on a device that doesn't run.
pub(crate) const NOT_RUNNING: &str = "The device isn't running";
/// The start of the reason device steps skip after a failure.
pub(crate) const EARLIER_FAILED: &str = "Not run because an earlier step failed";
/// The steps left when the workspace was closed (or its device stopped,
/// deleted or the app quit) during the run.
pub(crate) const WORKSPACE_CLOSED: &str = "The workspace was closed";
/// A second reopen on a device while one runs.
pub(crate) const REOPEN_RUNNING: &str =
    "A workspace is being opened on this device; wait until it has finished";

/// A reopen refused or stopped because the app is quitting.
pub(crate) const QUITTING: &str = "The app is quitting";

/// Why a reopen was stopped. Ordered: a later cancel never lowers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CancelReason {
    /// The workspace was closed; the device's window stays open.
    Unlinked = 1,
    /// The device's window closed, it stopped or was deleted, or the app
    /// quits: a proxy this reopen switched on goes off again.
    DeviceGone = 2,
}

impl CancelReason {
    fn from_u8(v: u8) -> Option<CancelReason> {
        match v {
            1 => Some(CancelReason::Unlinked),
            2 => Some(CancelReason::DeviceGone),
            _ => None,
        }
    }
}

/// The reopens running: at most one per device, each with its cancel
/// state (0, or a [`CancelReason`]).
///
/// A cancel must also reach a reopen that hasn't taken its slot yet (it
/// is still making its plan): each reopen takes a [`ReopenTicket`] before
/// anything else, and a slot taken with a ticket older than the device's
/// last cancel starts cancelled, with that reason. After quit no reopen
/// starts.
#[derive(Debug, Default)]
pub(crate) struct Reopens {
    state: Mutex<ReopensState>,
}

#[derive(Debug, Default)]
struct ReopensState {
    running: HashMap<String, Arc<AtomicU8>>,
    /// Bumped by every cancel.
    stamp: u64,
    /// Each device's last cancel for each reason (`Unlinked`, `DeviceGone`).
    cancelled_at: HashMap<String, [u64; 2]>,
    quitting: bool,
}

/// When a reopen began, taken before it does anything else.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReopenTicket(u64);

/// A device's reopen slot, held for the whole run; freed when dropped.
pub(crate) struct ReopenSlot<'a> {
    reopens: &'a Reopens,
    device: String,
    cancel: Arc<AtomicU8>,
}

impl Reopens {
    fn state(&self) -> std::sync::MutexGuard<'_, ReopensState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new reopen's ticket; refused once the app quits.
    pub(crate) fn ticket(&self) -> Result<ReopenTicket, WorkspaceError> {
        let s = self.state();
        if s.quitting {
            return Err(WorkspaceError::Busy(QUITTING.into()));
        }
        Ok(ReopenTicket(s.stamp))
    }

    /// Takes `device`'s slot for the reopen that took `ticket`; `Busy`
    /// while another reopen runs on it, or once the app quits. The slot
    /// starts cancelled when the device was closed, stopped or deleted, or
    /// its workspace closed, since the ticket was taken.
    pub(crate) fn begin(
        &self,
        device: &str,
        ticket: ReopenTicket,
    ) -> Result<ReopenSlot<'_>, WorkspaceError> {
        let mut s = self.state();
        if s.quitting {
            return Err(WorkspaceError::Busy(QUITTING.into()));
        }
        if s.running.contains_key(device) {
            return Err(WorkspaceError::Busy(REOPEN_RUNNING.into()));
        }
        let missed = match s.cancelled_at.get(device) {
            Some(&[_, gone]) if gone > ticket.0 => CancelReason::DeviceGone as u8,
            Some(&[unlinked, _]) if unlinked > ticket.0 => CancelReason::Unlinked as u8,
            _ => 0,
        };
        let cancel = Arc::new(AtomicU8::new(missed));
        s.running.insert(device.to_owned(), cancel.clone());
        Ok(ReopenSlot {
            reopens: self,
            device: device.to_owned(),
            cancel,
        })
    }

    /// Stops the reopen running on `device`, and one still making its plan:
    /// it does nothing more.
    pub(crate) fn cancel(&self, device: &str, why: CancelReason) {
        let mut s = self.state();
        s.stamp += 1;
        let stamp = s.stamp;
        let at = s.cancelled_at.entry(device.to_owned()).or_default();
        at[why as usize - 1] = stamp;
        if let Some(c) = s.running.get(device) {
            c.fetch_max(why as u8, Ordering::SeqCst);
        }
    }

    /// Quit: stops every reopen, and refuses new ones.
    pub(crate) fn quit(&self) {
        let mut s = self.state();
        s.quitting = true;
        for c in s.running.values() {
            c.fetch_max(CancelReason::DeviceGone as u8, Ordering::SeqCst);
        }
    }

    /// Whether the app is quitting.
    pub(crate) fn quitting(&self) -> bool {
        self.state().quitting
    }

    /// Why the reopen running on `device` was stopped, if one runs and was
    /// (tests only).
    #[cfg(test)]
    pub(crate) fn running_cancel(&self, device: &str) -> Option<CancelReason> {
        self.state()
            .running
            .get(device)
            .and_then(|c| CancelReason::from_u8(c.load(Ordering::SeqCst)))
    }
}

impl ReopenSlot<'_> {
    /// Why the run was stopped, if it was.
    pub(crate) fn cancelled(&self) -> Option<CancelReason> {
        CancelReason::from_u8(self.cancel.load(Ordering::SeqCst))
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled().is_some()
    }
}

impl Drop for ReopenSlot<'_> {
    fn drop(&mut self) {
        let mut s = self.reopens.state();
        if s.running
            .get(&self.device)
            .is_some_and(|c| Arc::ptr_eq(c, &self.cancel))
        {
            s.running.remove(&self.device);
        }
    }
}

/// What a step that ran did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ran {
    Done,
    /// The proxy step switched the proxy on (it wasn't on already).
    SwitchedProxyOn,
}

/// What running a step does: the core in the app, a fake in tests.
pub(crate) trait StepRunner {
    /// The device's state now.
    fn state(&self, device: &str) -> RunState;
    /// Starts the stopped device (from `snapshot` when there is one).
    async fn start(&self, device: &str, snapshot: Option<String>) -> Result<(), String>;
    /// Runs every step but Boot; `device` is the plan's target.
    async fn run(&self, step: &StepKind, device: Option<&str>) -> Result<Ran, String>;
    /// Says how a step went.
    fn report(&self, step: &StepKind, state: StepState);
    /// Whether the run was cancelled (see [`Reopens::cancel`]).
    fn closed(&self) -> bool;
    /// Whether it was cancelled because the device's window closed, it
    /// stopped or was deleted, or the app quits (not a workspace Close).
    fn device_gone(&self) -> bool;
    /// Turns the device's proxy off again.
    async fn proxy_off(&self, device: &str);
}

/// What happens to one step of the fresh plan.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pick {
    Run,
    /// Not ticked: nothing is said.
    NotChosen,
    /// Ticked but not run: said with this state.
    Refused(StepState),
}

/// Whether `a` and `b` are the same step of a plan (a CA install is one
/// step whichever identity it names).
fn same_step(a: &StepKind, b: &StepKind) -> bool {
    match (a, b) {
        (StepKind::InstallCa { .. }, StepKind::InstallCa { .. }) => true,
        _ => a == b,
    }
}

/// The steps that change the device: after a failure, those that follow
/// are skipped.
fn device_step(kind: &StepKind) -> bool {
    matches!(
        kind,
        StepKind::Identity
            | StepKind::Boot { .. }
            | StepKind::LoadSnapshot(_)
            | StepKind::InstallCa { .. }
            | StepKind::ProxyOn
    )
}

/// The steps that need the device running.
fn needs_running(kind: &StepKind) -> bool {
    matches!(
        kind,
        StepKind::LoadSnapshot(_) | StepKind::InstallCa { .. } | StepKind::ProxyOn
    )
}

/// The fresh plan's steps as `choices` run them, in plan order, then the
/// ticked steps the plan no longer has. A step runs only when it is ticked
/// and enabled in the fresh plan; a CA install also only when it names the
/// identity the fresh plan installs, given whether its Identity step runs.
fn picks(plan: &ReopenPlan, choices: &[StepKind]) -> Vec<(StepKind, Pick)> {
    let identity_runs = choices.contains(&StepKind::Identity)
        && plan
            .steps
            .iter()
            .any(|s| s.kind == StepKind::Identity && s.enabled.is_ok());
    let mut out: Vec<(StepKind, Pick)> = plan
        .steps
        .iter()
        .map(|s| {
            let step = match s.kind {
                StepKind::InstallCa { .. } => {
                    install_step_for(plan, identity_runs).unwrap_or_else(|| s.clone())
                }
                _ => s.clone(),
            };
            let chosen = choices.iter().find(|c| same_step(c, &step.kind));
            let pick = match (chosen, &step.enabled) {
                (None, _) => Pick::NotChosen,
                (Some(_), Err(reason)) => Pick::Refused(StepState::Skipped(reason.clone())),
                (Some(c), Ok(())) if *c != step.kind => {
                    Pick::Refused(StepState::Failed(CA_CHANGED.to_owned()))
                }
                (Some(_), Ok(())) => Pick::Run,
            };
            (step.kind, pick)
        })
        .collect();
    for c in choices {
        // The second test only drops a choice ticked twice.
        if !plan.steps.iter().any(|s| same_step(&s.kind, c)) && !out.iter().any(|(k, _)| k == c) {
            out.push((
                c.clone(),
                Pick::Refused(StepState::Skipped(STEP_GONE.to_owned())),
            ));
        }
    }
    out
}

/// Starts the device unless it runs or starts already, then waits until it
/// runs, looking every [`BOOT_POLL`], for at most `limit`.
async fn boot<R: StepRunner>(
    r: &R,
    device: &str,
    snapshot: Option<String>,
    limit: Duration,
) -> Result<(), String> {
    match r.state(device) {
        RunState::Running => return Ok(()),
        RunState::Stopping => {
            return Err(
                "The device is stopping; open the workspace again when it has stopped".to_owned(),
            );
        }
        // Started already: never a second start.
        RunState::Starting | RunState::Booting => {}
        RunState::Stopped | RunState::Failed(_) => {
            if r.closed() {
                return Err(WORKSPACE_CLOSED.to_owned());
            }
            r.start(device, snapshot).await?;
        }
    }
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if r.closed() {
            return Err(WORKSPACE_CLOSED.to_owned());
        }
        match r.state(device) {
            RunState::Running => return Ok(()),
            RunState::Stopped | RunState::Stopping => {
                return Err("The device stopped before it finished starting".to_owned());
            }
            RunState::Failed(why) => return Err(format!("The device couldn't start: {why}")),
            RunState::Starting | RunState::Booting => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "The device didn't finish starting within {} seconds",
                limit.as_secs()
            ));
        }
        tokio::time::sleep(BOOT_POLL).await;
    }
}

/// Runs the steps of `plan` (made from fresh facts) that `choices` tick and
/// it allows, in its order, saying how each went. A failure (a refused CA
/// change too) makes the device steps after it skip, with its reason; the
/// traffic step still runs. The Boot step waits at most `limit` for the
/// device to run. Once the run is closed (checked before every step and
/// during the Boot wait), every step left is skipped and nothing more is
/// done.
pub(crate) async fn run_steps<R: StepRunner>(
    r: &R,
    plan: &ReopenPlan,
    choices: &[StepKind],
    limit: Duration,
) {
    let device = plan.target.as_deref();
    let mut halted: Option<String> = None;
    for (kind, pick) in picks(plan, choices) {
        if pick == Pick::NotChosen {
            continue;
        }
        if r.closed() {
            r.report(&kind, StepState::Skipped(WORKSPACE_CLOSED.to_owned()));
            continue;
        }
        match pick {
            Pick::NotChosen => continue,
            Pick::Refused(state) => {
                if let StepState::Failed(why) = &state {
                    halted = Some(format!("{EARLIER_FAILED}: {why}"));
                }
                r.report(&kind, state);
                continue;
            }
            Pick::Run => {}
        }
        if device_step(&kind) {
            if let Some(why) = &halted {
                r.report(&kind, StepState::Skipped(why.clone()));
                continue;
            }
            let Some(d) = device else {
                r.report(&kind, StepState::Skipped(super::plan::CHOOSE_DEVICE.into()));
                continue;
            };
            if needs_running(&kind) && r.state(d) != RunState::Running {
                r.report(&kind, StepState::Skipped(NOT_RUNNING.to_owned()));
                continue;
            }
        }
        r.report(&kind, StepState::Running);
        let mut switched_off = None;
        let result = match (&kind, device) {
            (StepKind::Boot { snapshot }, Some(d)) => boot(r, d, snapshot.clone(), limit).await,
            (StepKind::Boot { .. }, None) => Ok(()),
            _ => r.run(&kind, device).await.map(|ran| {
                // The window closed (or the device went) while the proxy
                // came on: its close found it off, so it goes off here.
                // Only a proxy this step switched on, and never for a
                // workspace Close with the window still open.
                if let (Ran::SwitchedProxyOn, Some(d)) = (ran, device)
                    && r.device_gone()
                {
                    switched_off = Some(d);
                }
            }),
        };
        if let Some(d) = switched_off.take() {
            r.proxy_off(d).await;
            r.report(&kind, StepState::Skipped(WORKSPACE_CLOSED.to_owned()));
            continue;
        }
        if matches!(kind, StepKind::Boot { .. }) && r.closed() {
            r.report(&kind, StepState::Skipped(WORKSPACE_CLOSED.to_owned()));
            continue;
        }
        match result {
            Ok(()) => r.report(&kind, StepState::Done),
            Err(why) => {
                halted = Some(format!("{EARLIER_FAILED}: {why}"));
                r.report(&kind, StepState::Failed(why));
            }
        }
    }
}

/// A user error as one line for a step's state.
fn reason(e: &UserError) -> String {
    if e.details.is_empty() {
        e.title.clone()
    } else {
        format!("{}: {}", e.title, e.details)
    }
}

/// The steps as the app runs them.
struct CoreRunner<'a> {
    core: &'a SharedCore,
    workspace: WorkspaceId,
    manifest: WorkspaceManifest,
    scripts: WorkspaceScripts,
    /// The workspace's identity (its id) when it may be used here.
    identity: Option<String>,
    /// The device's reopen slot (`None` without a device).
    slot: Option<&'a ReopenSlot<'a>>,
}

impl CoreRunner<'_> {
    fn device<'d>(&self, device: Option<&'d str>) -> Result<&'d str, UserError> {
        device.ok_or_else(|| werr(REOPEN_FAILED, &no_device()))
    }

    async fn run_step(&self, step: &StepKind, device: Option<&str>) -> Result<Ran, UserError> {
        let core = self.core;
        let done = match step {
            StepKind::Upstream => {
                // Only the upstream fields change, through the settings'
                // own checks; the upstream CA file stays as it is.
                let mut next = core.settings();
                let p = &self.manifest.proxy;
                let (host, port) = p.upstream.clone().unzip();
                next.proxy.upstream_host = host;
                next.proxy.upstream_port = port;
                next.proxy.accept_invalid_upstream = p.accept_invalid_upstream;
                crate::components::update_settings(core.clone(), next).await
            }
            // The switch stays as it is (off unless the user turned it on).
            StepKind::Rules => {
                crate::rules::set_rules(core.clone(), self.scripts.rules.clone()).await
            }
            // Intercept stays off.
            StepKind::Intercept => {
                crate::intercept::set_settings(core.clone(), self.scripts.intercept.clone()).await
            }
            StepKind::Identity => {
                let d = self.device(device)?;
                let Some(identity) = &self.identity else {
                    return Err(werr(
                        "Couldn't use the certificate identity",
                        &WorkspaceError::Refused(
                            "The workspace's certificate identity can't be used here".into(),
                        ),
                    ));
                };
                crate::certs::assign_for_reopen(core, d, identity).await
            }
            StepKind::LoadSnapshot(name) => {
                let d = self.device(device)?;
                let client = core.client(d)?;
                crate::commands::load_snapshot(core, client, d, name).await
            }
            StepKind::InstallCa {
                identity: Some(identity),
            } => crate::certs::install_for_reopen(core, self.device(device)?, identity).await,
            StepKind::InstallCa { identity: None } => Err(werr(
                "Couldn't install the certificate",
                &WorkspaceError::Refused("This device has no usable certificate identity".into()),
            )),
            StepKind::ProxyOn => {
                let switched = crate::proxy::enable_now(core, self.device(device)?).await?;
                return Ok(if switched {
                    Ran::SwitchedProxyOn
                } else {
                    Ran::Done
                });
            }
            StepKind::ShowTraffic(part) => super::show_traffic(core, &self.workspace, part).await,
            // Run by `boot`.
            StepKind::Boot { .. } => Ok(()),
        };
        done.map(|()| Ran::Done)
    }
}

fn no_device() -> WorkspaceError {
    WorkspaceError::Refused(super::plan::CHOOSE_DEVICE.into())
}

impl StepRunner for CoreRunner<'_> {
    fn state(&self, device: &str) -> RunState {
        self.core.state_of(device)
    }

    async fn start(&self, device: &str, snapshot: Option<String>) -> Result<(), String> {
        // Never an emulator started while the app quits.
        if self.core.open_workspaces.reopens.quitting() {
            return Err(QUITTING.to_owned());
        }
        crate::supervisor::start_device(self.core, device, false, snapshot, false)
            .map_err(|e| reason(&e))
    }

    async fn run(&self, step: &StepKind, device: Option<&str>) -> Result<Ran, String> {
        self.run_step(step, device).await.map_err(|e| reason(&e))
    }

    fn closed(&self) -> bool {
        // A quit also stops a reopen without a device (it has no slot).
        self.slot.is_some_and(ReopenSlot::is_cancelled)
            || self.core.open_workspaces.reopens.quitting()
    }

    fn device_gone(&self) -> bool {
        self.slot.and_then(ReopenSlot::cancelled) == Some(CancelReason::DeviceGone)
            || self.core.open_workspaces.reopens.quitting()
    }

    async fn proxy_off(&self, device: &str) {
        crate::proxy::off_bounded(self.core, device).await;
    }

    fn report(&self, step: &StepKind, state: StepState) {
        self.core.emit(Event::WorkspaceStep {
            id: self.workspace.to_string(),
            step: step.clone(),
            state,
        });
    }
}

/// `WorkspaceCommand::Reopen`: links workspace `id` to the fresh plan's
/// device (refused when either is taken), then runs the steps `choices`
/// tick that the fresh plan allows. The Boot step waits at most `limit`.
pub(crate) async fn reopen(
    core: &SharedCore,
    id: String,
    target: Option<String>,
    choices: &[StepKind],
    limit: Duration,
    ticket: Result<ReopenTicket, WorkspaceError>,
) -> Result<(), UserError> {
    reopen_with(core, id, target, choices, limit, ticket, async {}).await
}

/// Runs between the last cancel check and `WorkspaceOpened` (tests
/// only), per data folder.
#[cfg(test)]
type Hook = (std::path::PathBuf, Box<dyn Fn() + Send>);
#[cfg(test)]
static BEFORE_OPENED: Mutex<Vec<Hook>> = Mutex::new(Vec::new());

fn before_opened(_core: &SharedCore) {
    #[cfg(test)]
    for (root, f) in BEFORE_OPENED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
    {
        if *root == _core.paths.root {
            f();
        }
    }
}

/// [`reopen`] (`ticket` taken before anything else, when the command
/// arrived), with `while_planning` awaited after it and
/// before the plan is made (tests close or quit there).
async fn reopen_with(
    core: &SharedCore,
    id: String,
    target: Option<String>,
    choices: &[StepKind],
    limit: Duration,
    ticket: Result<ReopenTicket, WorkspaceError>,
    while_planning: impl std::future::Future<Output = ()>,
) -> Result<(), UserError> {
    let title = REOPEN_FAILED;
    // A close, stop or quit since the ticket reaches this run even before
    // it holds its slot.
    let ticket = ticket.map_err(|e| werr(title, &e))?;
    let wid = parse_id(&id).map_err(|e| werr(title, &e))?;
    while_planning.await;
    let FreshPlan {
        plan,
        manifest,
        scripts,
        facts,
    } = fresh_plan(core, id.clone(), target, title).await?;
    // Held for the whole run: one reopen per device at a time. A run
    // without a device changes nothing on one and has no slot.
    let slot = match plan.target.as_deref() {
        Some(device) => Some(
            core.open_workspaces
                .reopens
                .begin(device, ticket)
                .map_err(|e| werr(title, &e))?,
        ),
        None => None,
    };
    let cancelled = || slot.as_ref().is_some_and(ReopenSlot::is_cancelled);
    match plan.target.clone() {
        // Closed, stopped or deleted while the plan was made: no link, and
        // every step is skipped below.
        Some(_) if cancelled() => {}
        Some(device) => {
            // No mark: every flow of the device counts as not saved yet.
            let epoch = core.proxy.live_store().version().0;
            let (w, d) = (wid.clone(), device.clone());
            blocking(core, move |c| {
                c.open_workspaces
                    .open(&c.workspaces, &d, &w, epoch)
                    .map(drop)
            })
            .await
            .map_err(|e| werr(title, &e))?;
            if cancelled() {
                // Closed or stopped while the link was made: it goes again
                // (a close found no link to end).
                if core.open_workspaces.close(&device).is_some() {
                    core.emit(Event::WorkspaceClosed { device });
                }
            } else {
                before_opened(core);
                core.emit(Event::WorkspaceOpened {
                    device: device.clone(),
                    id: id.clone(),
                    name: plan.name.clone(),
                });
                // A close or stop since the check above may have said
                // Closed before this Opened: the link ends (if it is still
                // there) and Closed comes again, after it.
                if cancelled() {
                    core.open_workspaces.close(&device);
                    core.emit(Event::WorkspaceClosed { device });
                }
            }
            emit_list(core).await;
        }
        None if core.open_workspaces.device_of(&wid).is_some() => {
            return Err(werr(
                title,
                &WorkspaceError::Busy("This workspace is open on another device".into()),
            ));
        }
        None => {}
    }
    let identity = workspace_identity(&manifest, &facts)
        .and_then(Result::ok)
        .map(|i| i.id.to_string());
    let runner = CoreRunner {
        core,
        workspace: wid,
        manifest,
        scripts,
        identity,
        slot: slot.as_ref(),
    };
    run_steps(&runner, &plan, choices, limit).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::workspace::{NewWorkspace, ReopenStep, WorkspaceCommand, WorkspaceProxy};
    use crate::{InterceptSettings, MatchMode, Rule, RuleSide, RuleTarget};
    use aemu_avd::{AvdMeta, DeviceKind, FormFactor};
    use aemu_platform::AppPaths;
    use std::path::Path;
    use std::sync::Mutex;

    // ---- The order of steps, with a fake runner ----

    /// A device and a log of what ran. `start` moves the device to
    /// `boots_to` after `polls` looks at its state.
    struct Fake {
        state: Mutex<RunState>,
        /// The state the device reaches, and the looks until then.
        pending: Mutex<Option<(RunState, u32)>>,
        boots_to: RunState,
        fail: Vec<StepKind>,
        calls: Mutex<Vec<String>>,
        reports: Mutex<Vec<(StepKind, StepState)>>,
        /// Looks at the state until the workspace is closed.
        close_after: Mutex<Option<u32>>,
        closed: std::sync::atomic::AtomicBool,
        /// The proxy was on already when ProxyOn ran (the user turned it
        /// on meanwhile).
        proxy_was_on: bool,
        /// A cancel that comes while ProxyOn runs.
        cancel_in_proxy_on: Option<CancelReason>,
        cancelled: Mutex<Option<CancelReason>>,
    }

    impl Fake {
        fn new(state: RunState, boots_to: RunState) -> Fake {
            Fake {
                state: Mutex::new(state),
                pending: Mutex::new(None),
                boots_to,
                fail: Vec::new(),
                calls: Mutex::default(),
                reports: Mutex::default(),
                close_after: Mutex::new(None),
                closed: Default::default(),
                proxy_was_on: false,
                cancel_in_proxy_on: None,
                cancelled: Mutex::new(None),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        fn reports(&self) -> Vec<(StepKind, StepState)> {
            self.reports.lock().unwrap().clone()
        }

        /// The last state said for `kind`.
        fn last(&self, kind: &StepKind) -> Option<StepState> {
            self.reports()
                .into_iter()
                .rev()
                .find(|(k, _)| k == kind)
                .map(|(_, s)| s)
        }
    }

    impl StepRunner for Fake {
        fn state(&self, _device: &str) -> RunState {
            if let Some(n) = self.close_after.lock().unwrap().as_mut() {
                if *n == 0 {
                    self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
                } else {
                    *n -= 1;
                }
            }
            let mut pending = self.pending.lock().unwrap();
            if let Some((to, polls)) = pending.as_mut() {
                if *polls == 0 {
                    *self.state.lock().unwrap() = to.clone();
                    *pending = None;
                } else {
                    *polls -= 1;
                }
            }
            self.state.lock().unwrap().clone()
        }

        async fn start(&self, device: &str, snapshot: Option<String>) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("start {device} {snapshot:?}"));
            *self.state.lock().unwrap() = RunState::Starting;
            *self.pending.lock().unwrap() = Some((self.boots_to.clone(), 3));
            Ok(())
        }

        async fn run(&self, step: &StepKind, device: Option<&str>) -> Result<Ran, String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{step:?} {device:?}"));
            if self.fail.contains(step) {
                return Err(format!("{step:?} broke"));
            }
            if *step == StepKind::ProxyOn {
                if let Some(why) = self.cancel_in_proxy_on {
                    *self.cancelled.lock().unwrap() = Some(why);
                }
                if !self.proxy_was_on {
                    return Ok(Ran::SwitchedProxyOn);
                }
            }
            Ok(Ran::Done)
        }

        fn report(&self, step: &StepKind, state: StepState) {
            self.reports.lock().unwrap().push((step.clone(), state));
        }

        fn closed(&self) -> bool {
            self.closed.load(std::sync::atomic::Ordering::SeqCst)
                || self.cancelled.lock().unwrap().is_some()
        }

        fn device_gone(&self) -> bool {
            *self.cancelled.lock().unwrap() == Some(CancelReason::DeviceGone)
        }

        async fn proxy_off(&self, device: &str) {
            self.calls
                .lock()
                .unwrap()
                .push(format!("proxy off {device}"));
        }
    }

    const DEV: &str = "research_1";

    fn ca(id: &str) -> StepKind {
        StepKind::InstallCa {
            identity: Some(id.into()),
        }
    }

    fn step(kind: StepKind, enabled: Result<(), String>) -> ReopenStep {
        ReopenStep {
            kind,
            text: String::new(),
            checked: true,
            enabled,
            note: None,
            depends_on: None,
        }
    }

    fn traffic() -> StepKind {
        StepKind::ShowTraffic("t-first".into())
    }

    /// Every kind of step, enabled, for `DEV`.
    fn full_plan() -> ReopenPlan {
        ReopenPlan {
            workspace: "00112233aabbccdd".into(),
            name: "Bank app test".into(),
            target: Some(DEV.into()),
            device: crate::workspace::DeviceMatch::Same,
            candidates: Vec::new(),
            steps: [
                StepKind::Upstream,
                StepKind::Rules,
                StepKind::Intercept,
                StepKind::Identity,
                StepKind::Boot { snapshot: None },
                ca("lab"),
                StepKind::ProxyOn,
                traffic(),
            ]
            .into_iter()
            .map(|k| step(k, Ok(())))
            .collect(),
            ca_variants: None,
            proxy_installs_ca: true,
            details: Default::default(),
        }
    }

    fn all_choices() -> Vec<StepKind> {
        full_plan()
            .steps
            .into_iter()
            .map(|s| s.kind)
            .rev()
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn reopen_runs_steps_in_order() {
        let fake = Fake::new(RunState::Stopped, RunState::Running);
        // Ticks in any order run in the plan's.
        run_steps(&fake, &full_plan(), &all_choices(), REOPEN_BOOT_LIMIT).await;
        let dev = format!("{:?}", Some(DEV));
        assert_eq!(
            fake.calls(),
            vec![
                format!("Upstream {dev}"),
                format!("Rules {dev}"),
                format!("Intercept {dev}"),
                format!("Identity {dev}"),
                format!("start {DEV} None"),
                format!("{:?} {dev}", ca("lab")),
                format!("ProxyOn {dev}"),
                format!("{:?} {dev}", traffic()),
            ]
        );
        // Each says Running, then Done, in that order.
        let reports = fake.reports();
        assert_eq!(reports.len(), 16);
        for (i, pair) in reports.chunks(2).enumerate() {
            assert_eq!(pair[0].0, full_plan().steps[i].kind);
            assert_eq!(pair[0].1, StepState::Running);
            assert_eq!(pair[1], (pair[0].0.clone(), StepState::Done));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unchecked_steps_are_not_run() {
        let fake = Fake::new(RunState::Running, RunState::Running);
        run_steps(
            &fake,
            &full_plan(),
            &[traffic(), StepKind::Rules],
            REOPEN_BOOT_LIMIT,
        )
        .await;
        let dev = format!("{:?}", Some(DEV));
        assert_eq!(
            fake.calls(),
            vec![format!("Rules {dev}"), format!("{:?} {dev}", traffic())]
        );
        // Nothing is said about the steps left unticked.
        assert!(
            fake.reports()
                .iter()
                .all(|(k, _)| *k == StepKind::Rules || *k == traffic()),
            "{:?}",
            fake.reports()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_step_in_fresh_plan_is_not_run_even_if_chosen() {
        let mut plan = full_plan();
        let gone = "The certificate identity Lab CA isn't on this computer";
        for s in plan.steps.iter_mut() {
            match s.kind {
                StepKind::Upstream => s.enabled = Err(super::super::plan::CHOOSE_DEVICE.into()),
                StepKind::Identity => s.enabled = Err(gone.into()),
                _ => {}
            }
        }
        // A stale dialog ticked them all, and a step the plan no longer has.
        let mut choices = all_choices();
        choices.push(StepKind::LoadSnapshot("clean_start".into()));
        let fake = Fake::new(RunState::Running, RunState::Running);
        run_steps(&fake, &plan, &choices, REOPEN_BOOT_LIMIT).await;
        let calls = fake.calls();
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("Upstream") || c.starts_with("Identity")),
            "{calls:?}"
        );
        assert!(!calls.iter().any(|c| c.starts_with("LoadSnapshot")));
        assert_eq!(
            fake.last(&StepKind::Upstream),
            Some(StepState::Skipped(super::super::plan::CHOOSE_DEVICE.into()))
        );
        assert_eq!(
            fake.last(&StepKind::Identity),
            Some(StepState::Skipped(gone.into()))
        );
        assert_eq!(
            fake.last(&StepKind::LoadSnapshot("clean_start".into())),
            Some(StepState::Skipped(STEP_GONE.into()))
        );
        // The others still ran.
        assert!(calls.iter().any(|c| c.starts_with("Rules")));
        assert!(calls.iter().any(|c| c.starts_with("ProxyOn")));
    }

    #[tokio::test(start_paused = true)]
    async fn ca_install_runs_only_the_identity_the_fresh_plan_names() {
        // The fresh plan installs "lab" with the Identity step, "own"
        // without it.
        let mut plan = full_plan();
        let at = plan
            .steps
            .iter()
            .position(|s| matches!(s.kind, StepKind::InstallCa { .. }))
            .unwrap();
        plan.steps[at].depends_on = Some(3);
        plan.ca_variants = Some(Box::new(crate::workspace::CaVariants {
            with_identity: step(ca("lab"), Ok(())),
            without_identity: step(ca("own"), Ok(())),
        }));
        // Identity unticked: the install of "own" the dialog showed runs.
        let fake = Fake::new(RunState::Running, RunState::Running);
        run_steps(&fake, &plan, &[ca("own")], REOPEN_BOOT_LIMIT).await;
        assert_eq!(
            fake.calls(),
            vec![format!("{:?} {:?}", ca("own"), Some(DEV))]
        );
        // A stale tick naming "lab" without the Identity step installs
        // nothing: never another identity than the one ticked.
        let fake = Fake::new(RunState::Running, RunState::Running);
        run_steps(&fake, &plan, &[ca("lab")], REOPEN_BOOT_LIMIT).await;
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        assert_eq!(
            fake.last(&ca("own")),
            Some(StepState::Failed(CA_CHANGED.into()))
        );
        // With the Identity step ticked, "lab" is the one.
        let fake = Fake::new(RunState::Running, RunState::Running);
        run_steps(
            &fake,
            &plan,
            &[StepKind::Identity, ca("lab")],
            REOPEN_BOOT_LIMIT,
        )
        .await;
        assert_eq!(
            fake.calls(),
            vec![
                format!("Identity {:?}", Some(DEV)),
                format!("{:?} {:?}", ca("lab"), Some(DEV))
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn boot_timeout_skips_device_steps_with_reason() {
        // The device never gets past Starting.
        let fake = Fake::new(RunState::Stopped, RunState::Starting);
        let limit = Duration::from_secs(5);
        let before = tokio::time::Instant::now();
        run_steps(&fake, &full_plan(), &all_choices(), limit).await;
        assert!(tokio::time::Instant::now() - before >= limit);
        let boot = StepKind::Boot { snapshot: None };
        let Some(StepState::Failed(why)) = fake.last(&boot) else {
            panic!("{:?}", fake.reports());
        };
        assert!(
            why.contains("didn't finish starting within 5 seconds"),
            "{why}"
        );
        for k in [ca("lab"), StepKind::ProxyOn] {
            let Some(StepState::Skipped(r)) = fake.last(&k) else {
                panic!("{k:?}: {:?}", fake.reports());
            };
            assert!(r.starts_with(EARLIER_FAILED) && r.contains(&why), "{r}");
        }
        // Neither ran; the saved traffic is still shown.
        let calls = fake.calls();
        assert!(
            !calls
                .iter()
                .any(|c| c.starts_with("InstallCa") || c.starts_with("ProxyOn"))
        );
        assert_eq!(fake.last(&traffic()), Some(StepState::Done));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_boot_keeps_traffic_step() {
        let fake = Fake::new(RunState::Stopped, RunState::Failed("exited early".into()));
        run_steps(&fake, &full_plan(), &all_choices(), REOPEN_BOOT_LIMIT).await;
        let Some(StepState::Failed(why)) = fake.last(&StepKind::Boot { snapshot: None }) else {
            panic!("{:?}", fake.reports());
        };
        assert!(why.contains("exited early"), "{why}");
        assert!(matches!(
            fake.last(&StepKind::ProxyOn),
            Some(StepState::Skipped(_))
        ));
        assert!(fake.calls().iter().any(|c| c.starts_with("ShowTraffic")));
        assert_eq!(fake.last(&traffic()), Some(StepState::Done));
    }

    #[tokio::test(start_paused = true)]
    async fn a_starting_device_is_waited_for_not_started_again() {
        let fake = Fake::new(RunState::Starting, RunState::Running);
        *fake.pending.lock().unwrap() = Some((RunState::Running, 5));
        run_steps(
            &fake,
            &full_plan(),
            &[StepKind::Boot { snapshot: None }, StepKind::ProxyOn],
            REOPEN_BOOT_LIMIT,
        )
        .await;
        let calls = fake.calls();
        assert!(!calls.iter().any(|c| c.starts_with("start")), "{calls:?}");
        assert_eq!(
            fake.last(&StepKind::Boot { snapshot: None }),
            Some(StepState::Done)
        );
        assert_eq!(fake.last(&StepKind::ProxyOn), Some(StepState::Done));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_step_skips_the_device_steps_after_it() {
        let mut fake = Fake::new(RunState::Running, RunState::Running);
        fake.fail = vec![StepKind::Identity];
        run_steps(&fake, &full_plan(), &all_choices(), REOPEN_BOOT_LIMIT).await;
        assert!(matches!(
            fake.last(&StepKind::Identity),
            Some(StepState::Failed(_))
        ));
        for k in [
            StepKind::Boot { snapshot: None },
            ca("lab"),
            StepKind::ProxyOn,
        ] {
            assert!(
                matches!(fake.last(&k), Some(StepState::Skipped(ref r)) if r.starts_with(EARLIER_FAILED)),
                "{k:?}"
            );
        }
        assert_eq!(fake.last(&traffic()), Some(StepState::Done));
    }

    #[tokio::test(start_paused = true)]
    async fn device_steps_skip_on_a_device_that_doesnt_run() {
        let fake = Fake::new(RunState::Stopped, RunState::Running);
        // Boot unticked: the device stays stopped.
        run_steps(
            &fake,
            &full_plan(),
            &[ca("lab"), StepKind::ProxyOn],
            REOPEN_BOOT_LIMIT,
        )
        .await;
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        assert_eq!(
            fake.last(&StepKind::ProxyOn),
            Some(StepState::Skipped(NOT_RUNNING.into()))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_workspace_stops_its_reopen_during_the_boot_wait() {
        // The device never runs; the workspace is closed on the 5th look.
        let fake = Fake::new(RunState::Stopped, RunState::Starting);
        *fake.close_after.lock().unwrap() = Some(5);
        run_steps(&fake, &full_plan(), &all_choices(), REOPEN_BOOT_LIMIT).await;
        // Started, then nothing more ran.
        let calls = fake.calls();
        assert_eq!(calls.len(), 5, "{calls:?}");
        assert_eq!(calls[4], format!("start {DEV} None"));
        for k in [
            StepKind::Boot { snapshot: None },
            ca("lab"),
            StepKind::ProxyOn,
            traffic(),
        ] {
            assert_eq!(
                fake.last(&k),
                Some(StepState::Skipped(WORKSPACE_CLOSED.into())),
                "{k:?}"
            );
        }
    }

    /// Runs ProxyOn and the traffic step on a running device, with a cancel
    /// for `why` while ProxyOn runs.
    async fn proxy_on_then_cancel(proxy_was_on: bool, why: CancelReason) -> Fake {
        let mut fake = Fake::new(RunState::Running, RunState::Running);
        fake.proxy_was_on = proxy_was_on;
        fake.cancel_in_proxy_on = Some(why);
        run_steps(
            &fake,
            &full_plan(),
            &[StepKind::ProxyOn, traffic()],
            REOPEN_BOOT_LIMIT,
        )
        .await;
        fake
    }

    fn proxy_turned_off(fake: &Fake) -> bool {
        fake.calls().iter().any(|c| c.starts_with("proxy off"))
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxy_the_user_turned_on_stays_on_after_a_cancel() {
        // The user's Enable came first: ProxyOn found it on.
        let fake = proxy_on_then_cancel(true, CancelReason::DeviceGone).await;
        assert!(!proxy_turned_off(&fake), "{:?}", fake.calls());
        assert_eq!(fake.last(&StepKind::ProxyOn), Some(StepState::Done));
    }

    #[tokio::test(start_paused = true)]
    async fn a_workspace_close_with_the_window_open_keeps_the_proxy_on() {
        let fake = proxy_on_then_cancel(false, CancelReason::Unlinked).await;
        assert!(!proxy_turned_off(&fake), "{:?}", fake.calls());
        assert_eq!(fake.last(&StepKind::ProxyOn), Some(StepState::Done));
        assert_eq!(
            fake.last(&traffic()),
            Some(StepState::Skipped(WORKSPACE_CLOSED.into()))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_window_close_turns_off_the_proxy_this_step_switched_on() {
        let fake = proxy_on_then_cancel(false, CancelReason::DeviceGone).await;
        assert!(
            fake.calls().contains(&format!("proxy off {DEV}")),
            "{:?}",
            fake.calls()
        );
        assert_eq!(
            fake.last(&StepKind::ProxyOn),
            Some(StepState::Skipped(WORKSPACE_CLOSED.into()))
        );
    }

    #[test]
    fn a_cancel_keeps_its_reason_and_the_stronger_one_wins() {
        let r = Reopens::default();
        let t = r.ticket().unwrap();
        r.cancel(DEV, CancelReason::Unlinked);
        let slot = r.begin(DEV, t).unwrap();
        assert_eq!(slot.cancelled(), Some(CancelReason::Unlinked));
        r.cancel(DEV, CancelReason::DeviceGone);
        assert_eq!(slot.cancelled(), Some(CancelReason::DeviceGone));
        r.cancel(DEV, CancelReason::Unlinked);
        assert_eq!(slot.cancelled(), Some(CancelReason::DeviceGone));
        drop(slot);
        // A window close before the slot counts as one.
        let t = r.ticket().unwrap();
        r.cancel(DEV, CancelReason::Unlinked);
        r.cancel(DEV, CancelReason::DeviceGone);
        assert_eq!(
            r.begin(DEV, t).unwrap().cancelled(),
            Some(CancelReason::DeviceGone)
        );
        // Quit counts as the device going.
        let slot = r.begin("research_2", r.ticket().unwrap()).unwrap();
        r.quit();
        assert_eq!(slot.cancelled(), Some(CancelReason::DeviceGone));
    }

    #[tokio::test(start_paused = true)]
    async fn a_ca_change_halts_the_device_steps_after_it() {
        let mut plan = full_plan();
        plan.ca_variants = Some(Box::new(crate::workspace::CaVariants {
            with_identity: step(ca("lab"), Ok(())),
            without_identity: step(ca("own"), Ok(())),
        }));
        // A stale "lab" tick without the Identity step, then ProxyOn.
        let fake = Fake::new(RunState::Running, RunState::Running);
        run_steps(
            &fake,
            &plan,
            &[ca("lab"), StepKind::ProxyOn, traffic()],
            REOPEN_BOOT_LIMIT,
        )
        .await;
        assert_eq!(
            fake.last(&ca("own")),
            Some(StepState::Failed(CA_CHANGED.into()))
        );
        let Some(StepState::Skipped(why)) = fake.last(&StepKind::ProxyOn) else {
            panic!("{:?}", fake.reports());
        };
        assert!(
            why.starts_with(EARLIER_FAILED) && why.contains(CA_CHANGED),
            "{why}"
        );
        // No certificate and no proxy: only the traffic was shown.
        assert_eq!(
            fake.calls(),
            vec![format!("{:?} {:?}", traffic(), Some(DEV))]
        );
    }

    // ---- With the core ----

    struct Fx {
        _dir: tempfile::TempDir,
        core: SharedCore,
        events: std::sync::mpsc::Receiver<Event>,
    }

    fn fake_avd(home: &Path, id: &str) {
        std::fs::create_dir_all(home.join(format!("{id}.avd"))).unwrap();
        std::fs::write(home.join(format!("{id}.ini")), "path=ignored\n").unwrap();
        std::fs::write(
            home.join(format!("{id}.avd")).join("config.ini"),
            "avd.ini.displayname=Pixel 8 (Research)\ntarget=android-36\nabi.type=arm64-v8a\n",
        )
        .unwrap();
        let meta = AvdMeta {
            kind: DeviceKind::Research,
            profile_id: "pixel_8".into(),
            form_factor: FormFactor::Phone,
            last_used: None,
            ca_installed: false,
            chrome_fix: None,
        };
        std::fs::write(
            home.join(format!("{id}.avd")).join("aemu.toml"),
            meta.to_toml().unwrap(),
        )
        .unwrap();
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        fake_avd(&paths.avd_home, DEV);
        fake_avd(&paths.avd_home, "research_2");
        let (core, events) = crate::test_core(paths);
        Fx {
            _dir: dir,
            core,
            events,
        }
    }

    fn rule() -> Rule {
        Rule {
            name: "rewrite".into(),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Literal,
            find: "a".into(),
            replace: "b".into(),
            scope: String::new(),
        }
    }

    impl Fx {
        /// A workspace recorded on `DEV`, changed by `edit`.
        fn workspace(&self, name: &str, edit: impl FnOnce(&mut NewWorkspace)) -> String {
            let avds = aemu_avd::list_avds(&self.core.paths.avd_home);
            let mut init = super::super::new_workspace_from(
                &self.core.settings(),
                &avds,
                Some(DEV),
                None,
                false,
                None,
            )
            .unwrap();
            edit(&mut init);
            self.core
                .workspaces
                .create(name, init)
                .unwrap()
                .id
                .to_string()
        }

        async fn reopen(
            &self,
            id: &str,
            target: Option<&str>,
            choices: Vec<StepKind>,
        ) -> Result<(), UserError> {
            super::super::run(
                &self.core,
                WorkspaceCommand::Reopen {
                    id: id.into(),
                    target: target.map(str::to_owned),
                    choices,
                },
            )
            .await
        }

        fn events(&self) -> Vec<Event> {
            self.events.try_iter().collect()
        }
    }

    fn steps_of(events: &[Event]) -> Vec<(StepKind, StepState)> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::WorkspaceStep { step, state, .. } => Some((step.clone(), state.clone())),
                _ => None,
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rules_switch_and_intercept_stay_off_after_reopen() {
        let f = fx();
        let intercept = InterceptSettings {
            pause_when: "host:bank.example".into(),
            ..InterceptSettings::default()
        };
        let id = f.workspace("Bank", |w| {
            w.scripts.rules = vec![rule()];
            w.scripts.intercept = intercept.clone();
        });
        f.reopen(&id, None, vec![StepKind::Rules, StepKind::Intercept])
            .await
            .unwrap();
        let settings = f.core.settings();
        assert_eq!(settings.match_replace.rules, vec![rule()]);
        assert_eq!(settings.intercept, intercept);
        assert!(!f.core.proxy.rules.is_on());
        assert!(!f.core.proxy.intercept.is_on(DEV));
        assert!(!f.core.proxy.strips_hsts(DEV));
        let events = f.events();
        assert_eq!(
            steps_of(&events),
            vec![
                (StepKind::Rules, StepState::Running),
                (StepKind::Rules, StepState::Done),
                (StepKind::Intercept, StepState::Running),
                (StepKind::Intercept, StepState::Done),
            ]
        );
        // Linked before the first step, with the live store's epoch.
        let opened = events
            .iter()
            .position(|e| matches!(e, Event::WorkspaceOpened { device, .. } if device == DEV))
            .expect("opened");
        let first_step = events
            .iter()
            .position(|e| matches!(e, Event::WorkspaceStep { .. }))
            .unwrap();
        assert!(opened < first_step);
        let link = f.core.open_workspaces.link(DEV).unwrap();
        assert_eq!(link.id.as_str(), id);
        assert_eq!(link.saved_through, None);
        assert_eq!(link.saved_epoch, f.core.proxy.live_store().version().0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn upstream_step_keeps_the_ca_path() {
        let f = fx();
        // A real CA file as the upstream CA.
        let keys = std::sync::Arc::new(aemu_platform::MemoryKeyStore::new());
        let mut certs =
            aemu_certs::CertStore::open(&f._dir.path().join("other-certs"), keys).unwrap();
        let ca_id = certs.create("Burp").unwrap();
        let ca_file = f._dir.path().join("burp.pem");
        std::fs::write(&ca_file, certs.cert_pem(&ca_id).unwrap()).unwrap();
        f.core.settings.lock().unwrap().proxy.upstream_ca = Some(ca_file.clone());
        let id = f.workspace("Bank", |w| {
            w.proxy = WorkspaceProxy {
                on: false,
                upstream: Some(("127.0.0.1".into(), 8080)),
                accept_invalid_upstream: true,
                block_quic: true,
            };
        });
        f.reopen(&id, None, vec![StepKind::Upstream]).await.unwrap();
        let p = f.core.settings().proxy;
        assert_eq!(p.upstream_host.as_deref(), Some("127.0.0.1"));
        assert_eq!(p.upstream_port, Some(8080));
        assert!(p.accept_invalid_upstream);
        assert_eq!(p.upstream_ca, Some(ca_file));
        assert_eq!(
            steps_of(&f.events()).last(),
            Some(&(StepKind::Upstream, StepState::Done))
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn second_workspace_on_device_is_refused() {
        let f = fx();
        let a = f.workspace("A", |_| {});
        let b = f.workspace("B", |_| {});
        f.reopen(&a, None, Vec::new()).await.unwrap();
        // Another workspace on the same device.
        let e = f.reopen(&b, Some(DEV), Vec::new()).await.unwrap_err();
        assert!(e.next_step.contains("Close the workspace"), "{e:?}");
        // The same workspace on another device.
        let e = f
            .reopen(&a, Some("research_2"), Vec::new())
            .await
            .unwrap_err();
        assert!(e.next_step.contains("open on another device"), "{e:?}");
        // ... or on a device it can't use (no target: still refused).
        let e = f.reopen(&a, Some("gone"), Vec::new()).await.unwrap_err();
        assert!(e.next_step.contains("open on another device"), "{e:?}");
        assert_eq!(
            f.core.open_workspaces.link(DEV).map(|l| l.id.to_string()),
            Some(a)
        );
        assert!(f.core.open_workspaces.link("research_2").is_none());
        // Nothing of B ran.
        assert!(
            !f.events()
                .iter()
                .any(|e| matches!(e, Event::WorkspaceStep { id, .. } if *id == b))
        );
    }

    /// The ends `events` report for workspace `w`.
    fn ends_of(events: &[Event], w: &str) -> Vec<Option<UserError>> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::WorkspaceReopenEnded { id, error } if id == w => Some(error.clone()),
                _ => None,
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_way_out_of_a_reopen_says_it_ended() {
        let f = fx();
        let a = f.workspace("A", |_| {});
        let b = f.workspace("B", |_| {});
        // Success.
        f.reopen(&a, None, Vec::new()).await.unwrap();
        assert_eq!(ends_of(&f.events(), &a), [None]);
        // Busy: the device has another workspace open.
        let e = f.reopen(&b, Some(DEV), Vec::new()).await.unwrap_err();
        assert_eq!(ends_of(&f.events(), &b), [Some(e)]);
        // A workspace that isn't there.
        let gone = "ffffffffffffffff";
        let e = f.reopen(gone, None, Vec::new()).await.unwrap_err();
        assert_eq!(e.title, crate::REOPEN_FAILED);
        assert_eq!(ends_of(&f.events(), gone), [Some(e)]);
        // Cancelled: the device stopped after the command came.
        super::super::run(&f.core, WorkspaceCommand::Close { device: DEV.into() })
            .await
            .unwrap();
        f.events();
        let early = ticket(&f);
        crate::commands::handle(&f.core, crate::Command::StopDevice(DEV.into()));
        let choices = all_steps(&f, &a).await;
        super::super::run_ticketed(
            &f.core,
            WorkspaceCommand::Reopen {
                id: a.clone(),
                target: None,
                choices,
            },
            Some(Ok(early)),
        )
        .await
        .unwrap();
        let events = f.events();
        assert!(!steps_of(&events).is_empty());
        assert_eq!(ends_of(&events, &a), [None]);
        // A run that stops without finishing (a panic) still ends.
        drop(ReopenEnd::new(&f.core, &a));
        let ends = ends_of(&f.events(), &a);
        assert!(matches!(ends.as_slice(), [Some(e)] if e.title == crate::REOPEN_FAILED));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_reopen_is_said_once() {
        let f = fx();
        let gone = "ffffffffffffffff";
        super::super::handle(
            &f.core,
            WorkspaceCommand::Reopen {
                id: gone.into(),
                target: None,
                choices: Vec::new(),
            },
        );
        let mut seen = Vec::new();
        for _ in 0..500 {
            seen.extend(f.events());
            if !ends_of(&seen, gone).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(matches!(ends_of(&seen, gone).as_slice(), [Some(_)]));
        tokio::time::sleep(Duration::from_millis(50)).await;
        seen.extend(f.events());
        assert!(
            !seen.iter().any(|e| matches!(e, Event::Error(_))),
            "no banner as well"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn link_ends_when_window_closes() {
        let f = fx();
        let a = f.workspace("A", |_| {});
        f.reopen(&a, None, Vec::new()).await.unwrap();
        assert!(f.core.open_workspaces.link(DEV).is_some());
        crate::commands::handle(&f.core, crate::Command::CloseStream(DEV.into()));
        assert!(f.core.open_workspaces.link(DEV).is_none());
        assert!(
            f.events()
                .iter()
                .any(|e| matches!(e, Event::WorkspaceClosed { device } if device == DEV))
        );
        // It can be opened again.
        f.reopen(&a, None, Vec::new()).await.unwrap();
        // ... and closed by its own command.
        super::super::run(&f.core, WorkspaceCommand::Close { device: DEV.into() })
            .await
            .unwrap();
        assert!(f.core.open_workspaces.link(DEV).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delete_device_ends_link_keeps_workspace() {
        let f = fx();
        let a = f.workspace("A", |_| {});
        f.reopen(&a, None, Vec::new()).await.unwrap();
        crate::devices::delete(&f.core, DEV).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while f.core.open_workspaces.link(DEV).is_some() {
            assert!(std::time::Instant::now() < deadline, "the link stayed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!f.core.paths.avd_home.join(format!("{DEV}.ini")).exists());
        let wid = WorkspaceId::parse(&a).unwrap();
        assert_eq!(f.core.workspaces.load(&wid).unwrap().name, "A");
        assert!(
            f.events()
                .iter()
                .any(|e| matches!(e, Event::WorkspaceClosed { device } if device == DEV))
        );
    }

    impl Fx {
        /// `DEV` is starting (and stays so until the test says otherwise).
        fn starting(&self) {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            std::mem::forget(rx);
            let live = crate::state::Live::new(RunState::Starting, "Phone".into(), tx);
            self.core.live().insert(DEV.into(), live);
        }

        /// A reopen of `id` on `DEV` with every step of its plan ticked,
        /// running in the background, once its Boot wait has begun.
        async fn reopen_waiting_for_boot(
            &self,
            id: &str,
        ) -> tokio::task::JoinHandle<Result<(), UserError>> {
            let fresh = fresh_plan(&self.core, id.into(), None, "plan")
                .await
                .unwrap();
            let choices: Vec<StepKind> = fresh.plan.steps.iter().map(|s| s.kind.clone()).collect();
            assert!(choices.contains(&StepKind::ProxyOn), "{choices:?}");
            let (core, id) = (self.core.clone(), id.to_owned());
            let task = tokio::spawn(async move {
                let ticket = core.open_workspaces.reopens.ticket();
                reopen(&core, id, None, &choices, REOPEN_BOOT_LIMIT, ticket).await
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                let waiting = self.events().into_iter().any(|e| {
                    matches!(
                        e,
                        Event::WorkspaceStep {
                            step: StepKind::Boot { .. },
                            state: StepState::Running,
                            ..
                        }
                    )
                });
                if waiting {
                    return task;
                }
                assert!(std::time::Instant::now() < deadline, "no boot wait");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn closing_the_window_during_the_boot_wait_skips_the_rest() {
        let f = fx();
        f.starting();
        let a = f.workspace("A", |w| w.proxy.on = true);
        let task = f.reopen_waiting_for_boot(&a).await;
        crate::commands::handle(&f.core, crate::Command::CloseStream(DEV.into()));
        // It ends long before the boot limit, the device still starting.
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the reopen ends")
            .unwrap()
            .unwrap();
        let steps = steps_of(&f.events());
        for k in [StepKind::Boot { snapshot: None }, StepKind::ProxyOn] {
            assert!(
                steps.contains(&(k.clone(), StepState::Skipped(WORKSPACE_CLOSED.into()))),
                "{k:?}: {steps:?}"
            );
        }
        assert!(
            !steps.iter().any(|(_, s)| *s == StepState::Done),
            "{steps:?}"
        );
        assert!(!crate::proxy::is_on(&f.core, DEV));
        assert!(f.core.open_workspaces.link(DEV).is_none());
        // The slot is free again.
        assert!(
            f.core
                .open_workspaces
                .reopens
                .begin(DEV, ticket(&f))
                .is_ok()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_reopen_on_the_device_during_a_run_is_busy() {
        let f = fx();
        f.starting();
        let a = f.workspace("A", |w| w.proxy.on = true);
        let b = f.workspace("B", |_| {});
        let task = f.reopen_waiting_for_boot(&a).await;
        // Even once A's link is gone, its run holds the device.
        f.core.open_workspaces.close(DEV);
        let e = f.reopen(&b, Some(DEV), Vec::new()).await.unwrap_err();
        assert!(e.next_step.contains(REOPEN_RUNNING), "{e:?}");
        assert!(f.core.open_workspaces.link(DEV).is_none());
        // A stop of the device ends A's run.
        f.core
            .open_workspaces
            .reopens
            .cancel(DEV, CancelReason::DeviceGone);
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the reopen ends")
            .unwrap()
            .unwrap();
        f.reopen(&b, Some(DEV), Vec::new()).await.unwrap();
    }

    fn ticket(f: &Fx) -> ReopenTicket {
        f.core.open_workspaces.reopens.ticket().unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stop_cancels_a_reopen_before_and_after_its_slot() {
        let f = fx();
        let slot = f
            .core
            .open_workspaces
            .reopens
            .begin(DEV, ticket(&f))
            .unwrap();
        crate::commands::handle(&f.core, crate::Command::StopDevice(DEV.into()));
        assert!(slot.is_cancelled());
        drop(slot);
        // A ticket taken before a Stop gives a cancelled slot; a later one
        // doesn't, nor does another device's.
        let early = ticket(&f);
        crate::commands::handle(&f.core, crate::Command::StopDevice(DEV.into()));
        let slot = f.core.open_workspaces.reopens.begin(DEV, early).unwrap();
        assert!(slot.is_cancelled());
        drop(slot);
        let slot = f
            .core
            .open_workspaces
            .reopens
            .begin(DEV, ticket(&f))
            .unwrap();
        assert!(!slot.is_cancelled());
        let other = f
            .core
            .open_workspaces
            .reopens
            .begin("research_2", early)
            .unwrap();
        assert!(!other.is_cancelled());
    }

    /// Every step of `id`'s plan.
    async fn all_steps(f: &Fx, id: &str) -> Vec<StepKind> {
        fresh_plan(&f.core, id.into(), None, "plan")
            .await
            .unwrap()
            .plan
            .steps
            .iter()
            .map(|s| s.kind.clone())
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn quit_during_plan_building_runs_nothing() {
        let f = fx();
        let a = f.workspace("A", |w| w.proxy.on = true);
        let choices = all_steps(&f, &a).await;
        assert!(choices.contains(&StepKind::Boot { snapshot: None }));
        let core = f.core.clone();
        let e = reopen_with(
            &f.core,
            a.clone(),
            None,
            &choices,
            REOPEN_BOOT_LIMIT,
            f.core.open_workspaces.reopens.ticket(),
            async move { crate::workspace::quit(&core) },
        )
        .await
        .unwrap_err();
        assert!(e.next_step.contains(QUITTING), "{e:?}");
        // No emulator started, no link, no step.
        assert!(f.core.live().get(DEV).is_none());
        assert!(f.core.open_workspaces.link(DEV).is_none());
        let events = f.events();
        assert!(steps_of(&events).is_empty(), "{events:?}");
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::WorkspaceOpened { .. }))
        );
        // And none starts after quit.
        let e = f.reopen(&a, None, choices).await.unwrap_err();
        assert!(e.next_step.contains(QUITTING), "{e:?}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn window_close_during_plan_building_skips_everything() {
        let f = fx();
        let a = f.workspace("A", |w| w.proxy.on = true);
        let choices = all_steps(&f, &a).await;
        let core = f.core.clone();
        reopen_with(
            &f.core,
            a.clone(),
            None,
            &choices,
            REOPEN_BOOT_LIMIT,
            f.core.open_workspaces.reopens.ticket(),
            async move {
                crate::commands::handle(&core, crate::Command::CloseStream(DEV.into()));
            },
        )
        .await
        .unwrap();
        let events = f.events();
        let steps = steps_of(&events);
        assert_eq!(steps.len(), choices.len(), "{steps:?}");
        for (k, s) in &steps {
            assert_eq!(*s, StepState::Skipped(WORKSPACE_CLOSED.into()), "{k:?}");
        }
        assert!(f.core.live().get(DEV).is_none());
        assert!(!crate::proxy::is_on(&f.core, DEV));
        assert!(f.core.open_workspaces.link(DEV).is_none());
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::WorkspaceOpened { .. }))
        );
        // A reopen after the close runs as usual.
        f.reopen(&a, None, Vec::new()).await.unwrap();
        assert!(f.core.open_workspaces.link(DEV).is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn quit_skips_the_rest_of_a_reopen_without_a_device() {
        let f = fx();
        let a = f.workspace("A", |w| w.device = None);
        let choices = vec![StepKind::Rules, StepKind::Intercept];
        let core = f.core.clone();
        // Past its ticket when the app quits; it has no slot to flag.
        let ticket = f.core.open_workspaces.reopens.ticket();
        reopen_with(
            &f.core,
            a,
            None,
            &choices,
            REOPEN_BOOT_LIMIT,
            ticket,
            async move { crate::workspace::quit(&core) },
        )
        .await
        .unwrap();
        let steps = steps_of(&f.events());
        assert_eq!(steps.len(), 2, "{steps:?}");
        for (k, s) in &steps {
            assert_eq!(*s, StepState::Skipped(WORKSPACE_CLOSED.into()), "{k:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn close_and_window_close_cancel_for_their_reasons() {
        let f = fx();
        let slot = f
            .core
            .open_workspaces
            .reopens
            .begin(DEV, ticket(&f))
            .unwrap();
        super::super::run(&f.core, WorkspaceCommand::Close { device: DEV.into() })
            .await
            .unwrap();
        assert_eq!(slot.cancelled(), Some(CancelReason::Unlinked));
        crate::commands::handle(&f.core, crate::Command::CloseStream(DEV.into()));
        assert_eq!(slot.cancelled(), Some(CancelReason::DeviceGone));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn window_close_cancels_the_reopen_before_the_proxy_looks() {
        let f = fx();
        let slot = f
            .core
            .open_workspaces
            .reopens
            .begin(DEV, ticket(&f))
            .unwrap();
        crate::commands::handle(&f.core, crate::Command::CloseStream(DEV.into()));
        let seen: Vec<_> = crate::proxy::WINDOW_CLOSED_SEEN
            .lock()
            .unwrap()
            .iter()
            .filter(|(root, _)| *root == f.core.paths.root)
            .map(|(_, why)| *why)
            .collect();
        // A ProxyOn step finishing after the proxy looked now always sees
        // the device gone, and turns the proxy off again.
        assert_eq!(seen, [Some(CancelReason::DeviceGone)]);
        drop(slot);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_close_just_before_opened_is_said_after_it() {
        let f = fx();
        let a = f.workspace("A", |_| {});
        let core = f.core.clone();
        BEFORE_OPENED.lock().unwrap().push((
            f.core.paths.root.clone(),
            Box::new(move || {
                crate::commands::handle(&core, crate::Command::CloseStream(DEV.into()));
            }),
        ));
        f.reopen(&a, None, Vec::new()).await.unwrap();
        BEFORE_OPENED
            .lock()
            .unwrap()
            .retain(|(root, _)| *root != f.core.paths.root);
        assert!(f.core.open_workspaces.link(DEV).is_none());
        let last = f
            .events()
            .into_iter()
            .rev()
            .find(|e| {
                matches!(e, Event::WorkspaceOpened { device, .. } | Event::WorkspaceClosed { device } if device == DEV)
            });
        assert!(
            matches!(last, Some(Event::WorkspaceClosed { .. })),
            "the window must not keep a link the core ended: {last:?}"
        );
    }

    /// `DEV` running, with its window open.
    fn window(f: &Fx) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::mem::forget(rx);
        let mut live = crate::state::Live::new(RunState::Running, "Phone".into(), tx);
        live.stream = Some(tokio::spawn(async {}).abort_handle());
        f.core.live().insert(DEV.into(), live);
    }

    async fn create_from_device(f: &Fx, name: &str) {
        super::super::run(
            &f.core,
            WorkspaceCommand::Create {
                name: name.into(),
                device: Some(DEV.into()),
                snapshot: None,
                open: true,
            },
        )
        .await
        .unwrap();
    }

    fn notices(events: &[Event]) -> Vec<String> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::WorkspaceNotice(m) => Some(m.clone()),
                _ => None,
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_from_a_device_with_its_window_open_opens_on_it() {
        let f = fx();
        window(&f);
        create_from_device(&f, "Bank").await;
        let link = f.core.open_workspaces.link(DEV).expect("linked");
        let m = f.core.workspaces.load(&link.id).unwrap();
        assert_eq!(m.name, "Bank");
        let events = f.events();
        assert!(events.iter().any(|e| matches!(
            e,
            Event::WorkspaceOpened { device, name, .. } if device == DEV && name == "Bank"
        )));
        assert!(steps_of(&events).is_empty(), "no reopen steps");
        assert!(notices(&events).is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_from_a_device_without_a_window_only_creates_and_says_so() {
        let f = fx();
        create_from_device(&f, "Bank").await;
        assert!(f.core.open_workspaces.link(DEV).is_none());
        assert_eq!(f.core.workspaces.list().len(), 1);
        let events = f.events();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::WorkspaceOpened { .. }))
        );
        let said = notices(&events);
        assert!(
            matches!(said.as_slice(), [m] if m.contains("Bank") && m.contains("window")),
            "{said:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_from_a_device_with_another_workspace_open_only_creates() {
        let f = fx();
        window(&f);
        let a = f.workspace("A", |_| {});
        f.reopen(&a, None, Vec::new()).await.unwrap();
        f.events();
        create_from_device(&f, "Bank").await;
        assert_eq!(f.core.open_workspaces.link(DEV).unwrap().id.as_str(), a);
        let said = notices(&f.events());
        assert!(
            matches!(said.as_slice(), [m] if m.contains("Bank") && m.contains("another workspace")),
            "{said:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn quit_stops_a_running_reopen() {
        let f = fx();
        f.starting();
        let a = f.workspace("A", |w| w.proxy.on = true);
        let task = f.reopen_waiting_for_boot(&a).await;
        crate::workspace::quit(&f.core);
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the reopen ends")
            .unwrap()
            .unwrap();
        let steps = steps_of(&f.events());
        assert!(
            steps.contains(&(
                StepKind::ProxyOn,
                StepState::Skipped(WORKSPACE_CLOSED.into())
            )),
            "{steps:?}"
        );
        assert!(!crate::proxy::is_on(&f.core, DEV));
    }
}
