//! The per-app transparent redirect (M7 F21, spec D21.1 to D21.6, D21.9):
//! "Send all web traffic through the proxy" for one app of a Research
//! device while its proxy is on. Firewall rules matched on the app's uid
//! (`aemu-adb` `netredir.rs`) send its TCP to ports 443 and 80 to the uid's
//! own pair of transparent listeners (D21.7 as amended: one pair per uid,
//! started and stopped through [`RedirectPorts`]), so apps that ignore the
//! proxy setting are seen too.
//!
//! Lifecycle: the switch-on probes the kernel first (D21.9) and adds the
//! rules under the device's proxy lock, which every proxy change takes too.
//! The rules go (removal checked on the device) on the switch off, the app
//! stopping (its last process: a logcat death marker triggers a check of
//! the uid's processes, which also runs every 10 s; our own Frida restarts
//! hold the redirect for at most 30 s), the proxy going off, device stop,
//! window close and quit (all through the proxy's off); the device-up sweep
//! removes leftovers of a crash or a snapshot.
//!
//! The state is memory only: never saved, exported, put in a workspace or
//! logged (`Debug` shows lengths only).

use crate::state::{SharedCore, uerr};
use crate::tools::LogLine;
use crate::{Event, devices};
use aemu_avd::DeviceKind;
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// The title of a refused or failed switch-on.
pub const REDIRECT_ON_FAILED: &str = "Couldn't send the app's web traffic through the proxy";
/// The title of a failed switch-off.
pub const REDIRECT_OFF_FAILED: &str =
    "Couldn't stop sending the app's web traffic through the proxy";
/// Why the redirect is unavailable on a Play Store device.
pub const REDIRECT_NEEDS_ROOT: &str = "Needs a Research device (root)";
/// Why the redirect is unavailable while the proxy is off.
pub const REDIRECT_NEEDS_PROXY: &str = "Turn the proxy on first.";
/// A redirect whose rules failed half-way (a row's `failed`).
pub const REDIRECT_PARTIAL: &str =
    "Some of this app's rules may be missing. Turn it on again, or turn it off.";
/// The most redirected app uids per device (each has its own pair of
/// listeners, and the host isolation rules list every pair's ports).
pub const MAX_REDIRECTS: usize = 8;
/// The most packages named for one shared uid.
const MAX_SHARED: usize = 16;

/// The backstop check of the app's processes (D21.6, plan call 8).
pub(crate) const ALIVE_EVERY: Duration = Duration::from_secs(10);
/// The other-ports counters are read this often (D21.4).
pub(crate) const COUNT_EVERY: Duration = Duration::from_secs(5);
/// How long one of our own restarts holds the redirect (plan call 8).
pub(crate) const RESTART_HOLD: Duration = Duration::from_secs(30);
/// The least time between two checks a death marker triggers (an app can
/// write log lines that look like markers).
pub(crate) const MARKER_GAP: Duration = Duration::from_secs(1);
/// The longest wait for a rule script.
const SCRIPT_LIMIT: Duration = Duration::from_secs(30);
/// The most output bytes of the probe, counter and process checks.
const OUT_CAP: usize = 256 * 1024;

/// A redirect command (`Command::Redirect`).
#[derive(Clone, PartialEq, Eq)]
pub enum RedirectCommand {
    /// Switch the redirect of `package`'s uid on (after the user's consent,
    /// [`redirect_consent`]). Answered with `Event::Redirect`, or an
    /// `Event::Error`.
    On { device: String, package: String },
    /// Switch it off. Answered with `Event::Redirect`, or an `Event::Error`.
    Off { device: String, package: String },
}

impl fmt::Debug for RedirectCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, device, package) = match self {
            RedirectCommand::On { device, package } => ("On", device, package),
            RedirectCommand::Off { device, package } => ("Off", device, package),
        };
        f.debug_struct(name)
            .field("device_len", &device.len())
            .field("package_len", &package.len())
            .finish()
    }
}

/// One redirected uid of a device, for the UI.
#[derive(Clone, PartialEq, Eq)]
pub struct RedirectRow {
    /// The package the redirect was switched on for.
    pub package: String,
    /// Every package of the uid (one, or a shared uid's).
    pub packages: Vec<String>,
    pub uid: u32,
    /// Connections to TCP ports other than 80 and 443, not captured (D21.4).
    pub other_ports: u64,
    /// The rules couldn't be set, nor removed again: some may be missing
    /// ([`REDIRECT_PARTIAL`]). A switch-on runs them again.
    pub failed: bool,
}

impl RedirectRow {
    /// The App label its flows carry: the package, or "shared uid: a, b"
    /// for a shared uid (D21.8; the transparent listeners' own label).
    pub fn label(&self) -> String {
        aemu_proxy::redirect_label(&self.packages)
    }
}

impl fmt::Debug for RedirectRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedirectRow")
            .field("package_len", &self.package.len())
            .field("packages", &self.packages.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

/// The consent text every switch-on asks (D21.2).
pub fn redirect_consent(package: &str, device: &str) -> String {
    format!(
        "Send {package}'s web traffic (TCP ports 80 and 443) through the proxy, even though it \
         ignores the proxy setting? This adds firewall rules on {device} for this app's user id; \
         they are removed when you turn it off, the app stops or the device stops."
    )
}

/// What a [`RedirectPorts`] call returns.
pub type PortsFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A started pair of transparent listeners: its TLS and HTTP ports and its
/// generation, which its stop names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairPorts {
    pub tls: u16,
    pub http: u16,
    pub generation: u64,
}

/// The transparent listener pairs (D21.7 as amended): one pair per
/// redirected uid, bound to 127.0.0.1, started with its redirect and
/// stopped with it.
pub trait RedirectPorts: Send + Sync {
    /// Starts uid `uid`'s pair on `device` (its `packages` name the flows);
    /// its ports and generation.
    fn start<'a>(
        &'a self,
        device: &'a str,
        uid: u32,
        packages: Vec<String>,
    ) -> PortsFuture<'a, Result<PairPorts, UserError>>;
    /// Stops uid `uid`'s pair of `generation` on `device` (nothing when the
    /// uid has none, or a newer one: a stop that comes late, after a new
    /// redirect of the uid, never closes the new pair).
    fn stop<'a>(&'a self, device: &'a str, uid: u32, generation: u64) -> PortsFuture<'a, ()>;
}

/// Before `proxy::wire_redirects` hands over the engine's pairs (and when
/// the core is gone): no pair can start, so no rule is ever added that
/// points at nothing.
struct NoListeners;

impl RedirectPorts for NoListeners {
    fn start<'a>(
        &'a self,
        _device: &'a str,
        _uid: u32,
        _packages: Vec<String>,
    ) -> PortsFuture<'a, Result<PairPorts, UserError>> {
        Box::pin(async {
            Err(uerr(
                REDIRECT_ON_FAILED,
                "The proxy can't take redirected connections yet.",
                "",
            ))
        })
    }

    fn stop<'a>(&'a self, _device: &'a str, _uid: u32, _generation: u64) -> PortsFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// One redirected uid.
struct Entry {
    package: String,
    packages: Vec<String>,
    tls: u16,
    http: u16,
    /// The pair's generation (its stop names it).
    generation: u64,
    other_ports: u64,
    /// A process of the uid was seen since the switch-on: only then does
    /// none mean the app stopped.
    seen_alive: bool,
    /// One of our own restarts holds the redirect.
    hold: Option<Hold>,
    /// Tells a check's answer from one for an earlier redirect of the uid.
    epoch: u64,
    /// The rules failed and couldn't be removed: some may be missing.
    failed: bool,
}

/// One of our own restarts of the app: its redirect stays until a fresh
/// process is seen (none, then one), for at most [`RESTART_HOLD`]. A
/// process seen before none is the old one, which the forced stop may
/// not have ended yet.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Hold {
    until: Instant,
    seen_gone: bool,
}

impl Hold {
    pub(crate) fn new(now: Instant) -> Self {
        Hold {
            until: now + RESTART_HOLD,
            seen_gone: false,
        }
    }
}

/// A device's redirects.
struct DeviceState {
    /// Tells this state from a later one of the device (its monitor ends
    /// when the state it was started for is gone).
    id: u64,
    uids: BTreeMap<u32, Entry>,
    /// Wakes the monitor for a death marker.
    wake: Arc<Notify>,
    /// A death marker of a redirected package was seen.
    marker: bool,
    monitor: Option<tokio::task::AbortHandle>,
}

/// A device command of the redirect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevCall {
    Probe,
    Packages,
    On { uid: u32, tls: u16, http: u16 },
    Off(u32),
    Sweep,
    Count,
    Alive(u32),
}

#[cfg(test)]
pub(crate) type FakeDevice = Arc<dyn Fn(&DevCall) -> Result<String, UserError> + Send + Sync>;

/// Every device's redirects (memory only), and the listener pairs.
pub(crate) struct Redirects {
    devices: Mutex<HashMap<String, DeviceState>>,
    /// Devices where rules of ours may remain (a cleanup not finished or
    /// failed), with the mark's number: the next switch-on, proxy-off or
    /// device-up sweeps first.
    dirty: Mutex<HashMap<String, u64>>,
    ports: Mutex<Arc<dyn RedirectPorts>>,
    #[cfg(test)]
    fake: Mutex<Option<FakeDevice>>,
    #[cfg(test)]
    slow: Mutex<Option<Duration>>,
}

impl Default for Redirects {
    fn default() -> Self {
        Redirects {
            devices: Mutex::default(),
            dirty: Mutex::default(),
            ports: Mutex::new(Arc::new(NoListeners)),
            #[cfg(test)]
            fake: Mutex::default(),
            #[cfg(test)]
            slow: Mutex::default(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Redirects {
    /// Sets what starts and stops the listener pairs.
    pub(crate) fn set_ports(&self, ports: Arc<dyn RedirectPorts>) {
        *lock(&self.ports) = ports;
    }

    fn ports(&self) -> Arc<dyn RedirectPorts> {
        Arc::clone(&lock(&self.ports))
    }

    /// Each redirected uid's transparent ports, as `(uid, port)` (the host
    /// isolation lets each through for its own uid only).
    pub(crate) fn owned_ports(&self, device: &str) -> Vec<(u32, u16)> {
        lock(&self.devices)
            .get(device)
            .map(|d| {
                d.uids
                    .iter()
                    .flat_map(|(uid, e)| [(*uid, e.tls), (*uid, e.http)])
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether rules of ours may remain on `device`.
    pub(crate) fn rules_may_remain(&self, device: &str) -> bool {
        lock(&self.dirty).contains_key(device)
    }

    /// The device's rows, by uid.
    fn rows(&self, device: &str) -> Vec<RedirectRow> {
        lock(&self.devices)
            .get(device)
            .map(|d| {
                d.uids
                    .iter()
                    .map(|(uid, e)| RedirectRow {
                        package: e.package.clone(),
                        packages: e.packages.clone(),
                        uid: *uid,
                        other_ports: e.other_ports,
                        failed: e.failed,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn set_fake(&self, fake: FakeDevice) {
        *lock(&self.fake) = Some(fake);
    }

    /// Makes every answer of the test device this late.
    #[cfg(test)]
    pub(crate) fn set_slow(&self, slow: Option<Duration>) {
        *lock(&self.slow) = slow;
    }
}

fn emit(core: &SharedCore, device: &str) {
    core.emit(Event::Redirect {
        device: device.to_owned(),
        rows: core.proxy.redirects.rows(device),
    });
}

/// Runs `call` on the device as root.
async fn run(core: &SharedCore, device: &str, call: &DevCall) -> Result<String, UserError> {
    #[cfg(test)]
    {
        let fake = lock(&core.proxy.redirects.fake).clone();
        if let Some(f) = fake {
            let slow = *lock(&core.proxy.redirects.slow);
            if let Some(d) = slow {
                tokio::time::sleep(d).await;
            }
            return f(call);
        }
    }
    let t = crate::tools::target(core, device).await?;
    t.require_root()?;
    let failed = |e: String| uerr("The device's firewall couldn't be changed", "Try again.", e);
    let script = |args: Result<Vec<String>, aemu_adb::RedirError>| {
        args.map_err(|e| {
            uerr(
                "The device's firewall couldn't be changed",
                "",
                e.to_string(),
            )
        })
    };
    let argv = match call {
        DevCall::Packages => {
            return t
                .adb
                .shell(&t.serial, &["pm", "list", "packages", "-U"])
                .await
                .map_err(|e| failed(e.to_string()));
        }
        DevCall::Probe => aemu_adb::redirect_probe_args(),
        DevCall::Count => aemu_adb::redirect_count_args(),
        DevCall::Alive(uid) => script(aemu_adb::redirect_alive_args(*uid))?,
        DevCall::On { uid, tls, http } => script(aemu_adb::redirect_on_args(*uid, *tls, *http))?,
        DevCall::Off(uid) => script(aemu_adb::redirect_off_args(*uid))?,
        DevCall::Sweep => aemu_adb::redirect_sweep_args(),
    };
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    if matches!(call, DevCall::Probe | DevCall::Count | DevCall::Alive(_)) {
        let out = t
            .adb
            .exec_out_bytes(&t.serial, &argv, OUT_CAP, SCRIPT_LIMIT)
            .await
            .map_err(|e| failed(e.to_string()))?;
        return Ok(String::from_utf8_lossy(&out.bytes).into_owned());
    }
    match tokio::time::timeout(SCRIPT_LIMIT, t.adb.shell(&t.serial, &argv)).await {
        Ok(r) => r.map_err(|e| failed(e.to_string())),
        Err(_) => Err(failed("the device didn't answer in time".to_owned())),
    }
}

/// Handles `Command::Redirect` in the background.
pub(crate) fn handle(core: &SharedCore, cmd: RedirectCommand) {
    let c = core.clone();
    tokio::spawn(async move {
        let r = match cmd {
            RedirectCommand::On { device, package } => on(&c, &device, &package).await,
            RedirectCommand::Off { device, package } => off(&c, &device, &package).await,
        };
        if let Err(e) = r {
            c.error(e);
        }
    });
}

/// The uid of `package` for user 0, and every user-0 package of that uid
/// (sorted, at most [`MAX_SHARED`]), from `pm list packages -U`.
fn uid_of(listing: &str, package: &str) -> Option<(u32, Vec<String>)> {
    let all = aemu_adb::parse_packages_with_uid(listing);
    let user0 = |uid: &u32| (aemu_adb::REDIR_UIDS.0..=aemu_adb::REDIR_UIDS.1).contains(uid);
    let uid = all
        .iter()
        .find(|(p, u)| p == package && user0(u))
        .map(|(_, u)| *u)?;
    // The app itself and at most MAX_SHARED - 1 others of its uid.
    let mut packages: Vec<String> = all
        .into_iter()
        .filter(|(p, u)| *u == uid && p != package)
        .map(|(p, _)| p)
        .collect();
    packages.sort();
    packages.dedup();
    packages.truncate(MAX_SHARED - 1);
    packages.push(package.to_owned());
    packages.sort();
    Some((uid, packages))
}

/// Switches the redirect of `package`'s uid on (D21.1 to D21.3, D21.9).
pub(crate) async fn on(core: &SharedCore, device: &str, package: &str) -> Result<(), UserError> {
    if devices::find_avd(core, device)?.meta.kind != DeviceKind::Research {
        return Err(uerr(
            REDIRECT_ON_FAILED,
            REDIRECT_NEEDS_ROOT,
            crate::NO_ROOT,
        ));
    }
    if core.state_of(device) != RunState::Running {
        return Err(uerr(REDIRECT_ON_FAILED, "Start the device first.", ""));
    }
    let lock_ = core.proxy.op_lock(device);
    let _one = lock_.lock().await;
    if core.proxy.closing() || !crate::proxy::is_on(core, device) {
        return Err(uerr(REDIRECT_ON_FAILED, REDIRECT_NEEDS_PROXY, ""));
    }
    // Rules of an unfinished cleanup go first (no redirect of the device
    // is on then: its state went with them).
    if core.proxy.redirects.rules_may_remain(device)
        && lock(&core.proxy.redirects.devices).get(device).is_none()
    {
        sweep_now(core, device)
            .await
            .map_err(|e| uerr(REDIRECT_ON_FAILED, "Try again.", e.details))?;
    }
    let probe = run(core, device, &DevCall::Probe).await?;
    if let Err(missing) = aemu_adb::parse_probe(&probe) {
        return Err(uerr(REDIRECT_ON_FAILED, missing.text(), ""));
    }
    let listing = run(core, device, &DevCall::Packages).await?;
    let (uid, packages) = uid_of(&listing, package).ok_or_else(|| {
        uerr(
            REDIRECT_ON_FAILED,
            "The app isn't installed for the device's main user.",
            "",
        )
    })?;
    // A working redirect of the uid is left as it is; a failed one runs its
    // rules again, with its own pair.
    let existing = lock(&core.proxy.redirects.devices)
        .get(device)
        .and_then(|d| d.uids.get(&uid))
        .map(|e| (e.failed, e.tls, e.http, e.epoch));
    let ports = core.proxy.redirects.ports();
    let (tls, http, epoch) = match existing {
        Some((false, ..)) => {
            emit(core, device);
            return Ok(());
        }
        Some((true, tls, http, epoch)) => (tls, http, epoch),
        None => {
            if lock(&core.proxy.redirects.devices)
                .get(device)
                .is_some_and(|d| d.uids.len() >= MAX_REDIRECTS)
            {
                return Err(uerr(
                    REDIRECT_ON_FAILED,
                    format!(
                        "At most {MAX_REDIRECTS} apps can be redirected at once. Turn another one off first."
                    ),
                    "",
                ));
            }
            let PairPorts {
                tls,
                http,
                generation,
            } = ports.start(device, uid, packages.clone()).await?;
            if let Err(e) = aemu_adb::redirect_on_args(uid, tls, http) {
                ports.stop(device, uid, generation).await;
                return Err(uerr(REDIRECT_ON_FAILED, "Try again.", e.to_string()));
            }
            let epoch = crate::state::next_epoch();
            let mut devices = lock(&core.proxy.redirects.devices);
            let d = devices
                .entry(device.to_owned())
                .or_insert_with(|| DeviceState {
                    id: crate::state::next_epoch(),
                    uids: BTreeMap::new(),
                    wake: Arc::new(Notify::new()),
                    marker: false,
                    monitor: None,
                });
            d.uids.insert(
                uid,
                Entry {
                    package: package.to_owned(),
                    packages,
                    tls,
                    http,
                    generation,
                    other_ports: 0,
                    seen_alive: false,
                    hold: None,
                    epoch,
                    failed: false,
                },
            );
            (tls, http, epoch)
        }
    };
    let ours = |core: &SharedCore| {
        lock(&core.proxy.redirects.devices)
            .get(device)
            .and_then(|d| d.uids.get(&uid))
            .is_some_and(|e| e.epoch == epoch)
    };
    // The host isolation rules let the pair's ports through before any
    // connection is sent to them. The proxy's off can run out of time and
    // abandon the redirects while this waits on the device: checked before
    // and after the rules.
    let added = if crate::proxy::is_on(core, device) && ours(core) {
        match crate::proxy::reisolate(core, device).await {
            Ok(()) => run(core, device, &DevCall::On { uid, tls, http }).await,
            Err(why) => Err(uerr(REDIRECT_ON_FAILED, "Try again.", why)),
        }
    } else {
        Err(uerr(REDIRECT_ON_FAILED, REDIRECT_NEEDS_PROXY, ""))
    };
    if !crate::proxy::is_on(core, device) || !ours(core) {
        back_out(core, device, uid, ours(core)).await;
        emit(core, device);
        return Err(uerr(REDIRECT_ON_FAILED, REDIRECT_NEEDS_PROXY, ""));
    }
    if let Err(e) = added {
        if run(core, device, &DevCall::Off(uid)).await.is_err() {
            // Some rules may be on the device and point at the pair: the
            // entry (marked failed) and the pair stay, so a switch-on runs
            // the rules again, and a switch-off, the app's stop or the
            // proxy's off removes them.
            if let Some(e) = lock(&core.proxy.redirects.devices)
                .get_mut(device)
                .and_then(|d| d.uids.get_mut(&uid))
            {
                e.failed = true;
            }
            ensure_monitor(core, device);
            emit(core, device);
            return Err(uerr(
                REDIRECT_ON_FAILED,
                "Some rules may have been added. Turn it off to remove them, then try again.",
                e.details,
            ));
        }
        let generation = forget_uid(core, device, uid);
        // Narrowed before the pair stops.
        let _ = crate::proxy::reisolate(core, device).await;
        if let Some(generation) = generation {
            ports.stop(device, uid, generation).await;
        }
        emit(core, device);
        return Err(e);
    }
    if let Some(e) = lock(&core.proxy.redirects.devices)
        .get_mut(device)
        .and_then(|d| d.uids.get_mut(&uid))
    {
        e.failed = false;
    }
    // Whether the app runs now (a redirect switched on before the app
    // starts waits for its first process).
    if let Ok(out) = run(core, device, &DevCall::Alive(uid)).await
        && aemu_adb::parse_alive(&out).is_some_and(|n| n > 0)
        && let Some(e) = lock(&core.proxy.redirects.devices)
            .get_mut(device)
            .and_then(|d| d.uids.get_mut(&uid))
    {
        e.seen_alive = true;
    }
    ensure_monitor(core, device);
    tracing::info!(device, "redirect on");
    emit(core, device);
    Ok(())
}

/// A switch-on that found the proxy off (its off ran out of time and
/// abandoned the redirects): the uid's rules go, and its entry and pair when
/// the abandon didn't already take them (`kept`). A removal that failed
/// leaves the device marked, with a sweep.
async fn back_out(core: &SharedCore, device: &str, uid: u32, kept: bool) {
    let off = run(core, device, &DevCall::Off(uid)).await;
    if kept && let Some(generation) = forget_uid(core, device, uid) {
        core.proxy
            .redirects
            .ports()
            .stop(device, uid, generation)
            .await;
    }
    if off.is_err() && !core.proxy.redirects.rules_may_remain(device) {
        let mark = mark_dirty(core, device);
        let (c, d) = (core.clone(), device.to_owned());
        tokio::spawn(async move { sweep_later(&c, &d, mark).await });
    }
}

/// Takes the uid's entry out of the state (the monitor ends by itself with
/// the device's last one: this may run inside it); its pair's generation.
fn forget_uid(core: &SharedCore, device: &str, uid: u32) -> Option<u64> {
    let mut devices = lock(&core.proxy.redirects.devices);
    let mut generation = None;
    let empty = devices.get_mut(device).is_some_and(|d| {
        generation = d.uids.remove(&uid).map(|e| e.generation);
        d.uids.is_empty()
    });
    if empty {
        devices.remove(device);
    }
    generation
}

/// Switches the redirect of `package`'s uid off.
pub(crate) async fn off(core: &SharedCore, device: &str, package: &str) -> Result<(), UserError> {
    let lock_ = core.proxy.op_lock(device);
    let _one = lock_.lock().await;
    let uid = lock(&core.proxy.redirects.devices)
        .get(device)
        .and_then(|d| {
            d.uids
                .iter()
                .find(|(_, e)| e.package == package || e.packages.iter().any(|p| p == package))
                .map(|(uid, _)| *uid)
        });
    let Some(uid) = uid else {
        emit(core, device);
        return Ok(());
    };
    remove_uid(core, device, uid).await
}

/// Removes uid `uid`'s rules (checked on the device), then its entry and
/// pair; the device's proxy lock held. A removal that failed keeps the
/// entry and the pair (the rules still point at it), with the error.
async fn remove_uid(core: &SharedCore, device: &str, uid: u32) -> Result<(), UserError> {
    if let Err(e) = run(core, device, &DevCall::Off(uid)).await {
        return Err(uerr(REDIRECT_OFF_FAILED, "Try again.", e.details));
    }
    let generation = forget_uid(core, device, uid);
    // The isolation is narrowed before the pair's ports close.
    if crate::proxy::is_on(core, device)
        && let Err(why) = crate::proxy::reisolate(core, device).await
    {
        tracing::info!(
            device,
            "host isolation not narrowed after a redirect: {why}"
        );
    }
    if let Some(generation) = generation {
        core.proxy
            .redirects
            .ports()
            .stop(device, uid, generation)
            .await;
    }
    tracing::info!(device, "redirect off");
    emit(core, device);
    Ok(())
}

/// The device's proxy goes off (its lock held): every redirect of the
/// device ends. With `adb` (the device runs) the sweep of every rule of
/// ours runs here, before the caller goes on (at most [`OFF_SWEEP_LIMIT`]:
/// a quit or a device stop that follows must find the rules gone), and
/// only a sweep that ran out of time is left to [`sweep_later`]. Without
/// `adb` (the device is gone) only the state and the pairs go, and the
/// device stays marked "rules may remain" for its next proxy on.
pub(crate) async fn proxy_off(core: &SharedCore, device: &str, adb: bool) {
    let (pairs, sweep) = drop_state(core, device, adb);
    // The pairs stop in their own task first, which no time limit on the
    // caller can cut off.
    finish_later(core, device, pairs, None);
    let Some(mark) = sweep else {
        return;
    };
    match tokio::time::timeout(OFF_SWEEP_LIMIT, sweep_now(core, device)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => sweep_failed(core, device, &e),
        Err(_) => finish_later(core, device, Vec::new(), Some(mark)),
    }
}

/// The longest inline sweep of [`proxy_off`]: half the 3 s off budget, so
/// clearing the device's proxy setting still fits after it.
const OFF_SWEEP_LIMIT: Duration = Duration::from_millis(1500);

/// The device's proxy went off without its lock (its off ran out of time,
/// or quit): every redirect of the device ends at once. No waiting here.
pub(crate) fn abandon(core: &SharedCore, device: &str) {
    let (pairs, sweep) = drop_state(core, device, true);
    finish_later(core, device, pairs, sweep);
}

/// Drops the device's redirect state (the monitor stops); its pairs, and
/// with `adb` the mark to sweep. A device that had redirects is marked
/// "rules may remain" (also without `adb`: the rules stay in a device that
/// is gone, or in its snapshot, until a sweep); with `adb` an earlier mark
/// is swept too. The mark stays when a sweep fails (the user is told), so
/// the next switch-on, proxy on or off, or device-up sweeps again.
fn drop_state(core: &SharedCore, device: &str, adb: bool) -> (Vec<(u32, u64)>, Option<u64>) {
    let state = lock(&core.proxy.redirects.devices).remove(device);
    let had = state.is_some();
    let pairs: Vec<(u32, u64)> = state
        .map(|mut s| {
            if let Some(m) = s.monitor.take() {
                m.abort();
            }
            s.uids
                .into_iter()
                .map(|(uid, e)| (uid, e.generation))
                .collect()
        })
        .unwrap_or_default();
    let mark = if had {
        Some(mark_dirty(core, device))
    } else {
        lock(&core.proxy.redirects.dirty).get(device).copied()
    };
    if had {
        tracing::info!(device, "redirects off");
        emit(core, device);
    }
    (pairs, mark.filter(|_| adb))
}

/// One task of its own stops the pairs and (with a mark) runs
/// [`sweep_later`]: one sweep of every rule of ours, under the device's
/// lock once it is free.
fn finish_later(core: &SharedCore, device: &str, pairs: Vec<(u32, u64)>, sweep: Option<u64>) {
    if pairs.is_empty() && sweep.is_none() {
        return;
    }
    let (c, d) = (core.clone(), device.to_owned());
    tokio::spawn(async move {
        let ports = c.proxy.redirects.ports();
        // Each stop names its pair's generation: one that runs after a new
        // redirect of the uid started leaves the new pair alone.
        for (uid, generation) in pairs {
            ports.stop(&d, uid, generation).await;
        }
        if let Some(mark) = sweep {
            sweep_later(&c, &d, mark).await;
        }
    });
}

/// A sweep failed: logged, and the user told (the mark stays).
fn sweep_failed(core: &SharedCore, device: &str, e: &UserError) {
    tracing::warn!(device, details = %e.details, "redirect rules may be left until the next device-up");
    core.emit(Event::ProxyNotice {
        device: device.to_owned(),
        message: "Some redirect rules may still be on the device. They are removed when you turn the proxy on or off again, or when the device starts.".to_owned(),
    });
}

/// Marks `device` "rules may remain"; the mark's number.
fn mark_dirty(core: &SharedCore, device: &str) -> u64 {
    let mark = crate::state::next_epoch();
    lock(&core.proxy.redirects.dirty).insert(device.to_owned(), mark);
    mark
}

/// The detached sweep of [`proxy_off`]: under the device's lock (taken
/// once the caller lets go of it), and only while its mark is the latest
/// (a switch-on or device-up that swept meanwhile cleared it).
async fn sweep_later(core: &SharedCore, device: &str, mark: u64) {
    let lock_ = core.proxy.op_lock(device);
    let _one = lock_.lock().await;
    if lock(&core.proxy.redirects.dirty).get(device) != Some(&mark) {
        return;
    }
    if core.state_of(device) != RunState::Running {
        // Swept at its next device-up.
        return;
    }
    match sweep_now(core, device).await {
        // The host isolation no longer lets any pair through.
        Ok(()) => crate::proxy::isolate_after_redirects(core, device).await,
        Err(e) => sweep_failed(core, device, &e),
    }
}

/// The proxy goes on (its lock held): a device marked "rules may remain"
/// is swept (a failure keeps the mark and is only logged: the proxy itself
/// doesn't need the sweep).
pub(crate) async fn sweep_if_marked(core: &SharedCore, device: &str) {
    if core.proxy.redirects.rules_may_remain(device)
        && let Err(e) = sweep_now(core, device).await
    {
        tracing::warn!(device, details = %e.details, "redirect rules may be left until the next device-up");
    }
}

/// Sweeps every rule of ours from `device` (its lock held); the mark goes
/// when the sweep worked.
async fn sweep_now(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let mark = lock(&core.proxy.redirects.dirty).get(device).copied();
    run(core, device, &DevCall::Sweep).await?;
    let mut dirty = lock(&core.proxy.redirects.dirty);
    if mark.is_none() || dirty.get(device).copied() == mark {
        dirty.remove(device);
    }
    Ok(())
}

/// A device came up (start, attach, snapshot load; the device's proxy lock
/// held): any redirect state of an earlier run is dropped and every rule of
/// ours on the device is swept (a crash or a snapshot can leave them).
/// Whether any redirect state was dropped (the host isolation then needs
/// narrowing).
pub(crate) async fn device_up(core: &SharedCore, device: &str) -> bool {
    let had = lock(&core.proxy.redirects.devices).contains_key(device);
    proxy_off(core, device, false).await;
    if let Err(e) = sweep_now(core, device).await {
        mark_dirty(core, device);
        tracing::warn!(device, details = %e.details, "stale redirect rules not swept");
    }
    had
}

/// Our own uninstall of `package` on `device` (the patched install): the
/// redirect of its uid ends at once (its uid may go to another app).
pub(crate) async fn package_gone(core: &SharedCore, device: &str, package: &str) {
    let lock_ = core.proxy.op_lock(device);
    let _one = lock_.lock().await;
    let uids: Vec<u32> = lock(&core.proxy.redirects.devices)
        .get(device)
        .map(|d| {
            d.uids
                .iter()
                .filter(|(_, e)| e.packages.iter().any(|p| p == package))
                .map(|(uid, _)| *uid)
                .collect()
        })
        .unwrap_or_default();
    for uid in uids {
        if let Err(e) = remove_uid(core, device, uid).await {
            tracing::warn!(device, details = %e.details, "an uninstalled app's redirect rules stay");
        }
    }
}

/// One of our own restarts of `package` (a Frida spawn): its redirect is
/// held until the new process is seen, for at most [`RESTART_HOLD`].
pub(crate) fn hold_for_restart(core: &SharedCore, device: &str, package: &str) {
    let mut devices = lock(&core.proxy.redirects.devices);
    let Some(d) = devices.get_mut(device) else {
        return;
    };
    for e in d.uids.values_mut() {
        if e.packages.iter().any(|p| p == package) {
            e.hold = Some(Hold::new(Instant::now()));
        }
    }
}

/// Logcat lines of `device` as they are fed to the UI: a process-death
/// marker of a redirected package triggers a check of its uid's processes
/// (never a removal by itself: another process may live).
pub(crate) fn on_log_lines(core: &SharedCore, device: &str, lines: &[LogLine]) {
    let mut devices = lock(&core.proxy.redirects.devices);
    let Some(d) = devices.get_mut(device) else {
        return;
    };
    let mut seen = false;
    for line in lines
        .iter()
        .filter(|l| l.tag == "ActivityManager" && l.message.starts_with("Process "))
    {
        let kind = crate::logevents::Annotator::new(None).annotate(line).kind;
        let crate::logevents::LineKind::ProcessEnded { package, .. } = kind else {
            continue;
        };
        let name = package.split(':').next().unwrap_or_default();
        if d.uids
            .values()
            .any(|e| e.packages.iter().any(|p| p == name))
        {
            seen = true;
        }
    }
    if seen {
        d.marker = true;
        d.wake.notify_one();
    }
}

/// When the monitor's checks are due: the counters every [`COUNT_EVERY`],
/// the processes every [`ALIVE_EVERY`] and after a death marker (at most
/// once per [`MARKER_GAP`]).
#[derive(Debug)]
pub(crate) struct Schedule {
    next_count: Instant,
    next_alive: Instant,
    marker: bool,
    last_marker: Option<Instant>,
}

/// Which checks are due now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Due {
    pub count: bool,
    pub alive: bool,
}

impl Schedule {
    pub(crate) fn new(now: Instant) -> Self {
        Schedule {
            next_count: now + COUNT_EVERY,
            next_alive: now + ALIVE_EVERY,
            marker: false,
            last_marker: None,
        }
    }

    /// A death marker was seen.
    pub(crate) fn marker(&mut self) {
        self.marker = true;
    }

    /// When a marker's check may run (`now` for the first one).
    fn marker_at(&self, now: Instant) -> Option<Instant> {
        self.marker
            .then(|| self.last_marker.map_or(now, |t| t + MARKER_GAP))
    }

    /// When the next check is due, seen at `now`.
    pub(crate) fn wake_at(&self, now: Instant) -> Instant {
        let at = self.next_count.min(self.next_alive);
        self.marker_at(now).map_or(at, |m| at.min(m))
    }

    /// The checks due at `now` (and the next ones planned).
    pub(crate) fn take(&mut self, now: Instant) -> Due {
        let count = now >= self.next_count;
        if count {
            self.next_count = now + COUNT_EVERY;
        }
        let by_marker = self.marker_at(now).is_some_and(|m| now >= m);
        let alive = now >= self.next_alive || by_marker;
        if alive {
            self.next_alive = now + ALIVE_EVERY;
            if by_marker {
                self.marker = false;
                self.last_marker = Some(now);
            }
        }
        Due { count, alive }
    }
}

/// What one check of the uid's processes means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Keep,
    /// The app stopped: its rules go.
    Remove,
    /// No process, and none was ever seen: the app may not have started
    /// yet, or may be gone. The packages are read again, and the rules go
    /// when the package no longer has the uid (D21.8: a new app that
    /// reuses the uid never inherits the redirect).
    CheckInstalled,
}

/// The check's answer (`None`: unreadable or failed, which removes
/// nothing) for one redirect at `now`.
fn verdict(e: &mut Entry, processes: Option<u32>, now: Instant) -> Verdict {
    let held = e.hold.as_mut().filter(|h| now < h.until);
    match (processes, held) {
        (None, _) => Verdict::Keep,
        (Some(n), Some(h)) if n > 0 => {
            // The old process (before the stop) keeps the hold; a process
            // after one with none is the new one.
            e.seen_alive = true;
            if h.seen_gone {
                e.hold = None;
            }
            Verdict::Keep
        }
        (Some(_), Some(h)) => {
            h.seen_gone = true;
            Verdict::Keep
        }
        (Some(n), None) => {
            e.hold = None;
            if n > 0 {
                e.seen_alive = true;
                Verdict::Keep
            } else if e.seen_alive {
                Verdict::Remove
            } else {
                Verdict::CheckInstalled
            }
        }
    }
}

fn ensure_monitor(core: &SharedCore, device: &str) {
    let mut devices = lock(&core.proxy.redirects.devices);
    let Some(d) = devices.get_mut(device) else {
        return;
    };
    if d.monitor.as_ref().is_some_and(|m| !m.is_finished()) {
        return;
    }
    let (c, dev, wake) = (core.clone(), device.to_owned(), Arc::clone(&d.wake));
    d.monitor = Some(tokio::spawn(monitor(c, dev, d.id, wake)).abort_handle());
}

/// Whether `device`'s redirect state is still the one with `id`.
fn same_state(core: &SharedCore, device: &str, id: u64) -> bool {
    lock(&core.proxy.redirects.devices)
        .get(device)
        .is_some_and(|d| d.id == id)
}

/// While the device has redirects: the counters and the app-stop checks.
async fn monitor(core: SharedCore, device: String, id: u64, wake: Arc<Notify>) {
    let mut schedule = Schedule::new(Instant::now());
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(schedule.wake_at(Instant::now())) => {}
            () = wake.notified() => {}
        }
        let marked = lock(&core.proxy.redirects.devices)
            .get_mut(&device)
            .filter(|d| d.id == id)
            .is_some_and(|d| std::mem::take(&mut d.marker));
        if marked {
            schedule.marker();
        }
        if !same_state(&core, &device, id) {
            return;
        }
        let due = schedule.take(Instant::now());
        if due.count {
            read_counts(&core, &device).await;
        }
        if due.alive {
            check_alive(&core, &device).await;
        }
        if !same_state(&core, &device, id) {
            return;
        }
    }
}

/// Reads the other-ports counters; sends the rows when one changed.
async fn read_counts(core: &SharedCore, device: &str) {
    let Ok(out) = run(core, device, &DevCall::Count).await else {
        return;
    };
    let changed = {
        let mut devices = lock(&core.proxy.redirects.devices);
        let Some(d) = devices.get_mut(device) else {
            return;
        };
        let mut changed = false;
        for (uid, e) in &mut d.uids {
            if let Some(n) = aemu_adb::parse_other_ports(&out, *uid)
                && n != e.other_ports
            {
                e.other_ports = n;
                changed = true;
            }
        }
        changed
    };
    if changed {
        emit(core, device);
    }
}

/// Checks each redirected uid's processes; a uid whose app stopped loses
/// its rules. Each read and its verdict run under the device's proxy lock,
/// only while the redirect is still the one checked.
async fn check_alive(core: &SharedCore, device: &str) {
    let uids: Vec<(u32, u64)> = lock(&core.proxy.redirects.devices)
        .get(device)
        .map(|d| d.uids.iter().map(|(u, e)| (*u, e.epoch)).collect())
        .unwrap_or_default();
    for (uid, epoch) in uids {
        let lock_ = core.proxy.op_lock(device);
        let _one = lock_.lock().await;
        let current = |core: &SharedCore| {
            lock(&core.proxy.redirects.devices)
                .get(device)
                .and_then(|d| d.uids.get(&uid))
                .is_some_and(|e| e.epoch == epoch)
        };
        if !current(core) {
            continue;
        }
        let processes = run(core, device, &DevCall::Alive(uid))
            .await
            .ok()
            .and_then(|out| aemu_adb::parse_alive(&out));
        let seen = lock(&core.proxy.redirects.devices)
            .get_mut(device)
            .and_then(|d| d.uids.get_mut(&uid))
            .filter(|e| e.epoch == epoch)
            .map(|e| (verdict(e, processes, Instant::now()), e.package.clone()));
        let remove = match seen {
            Some((Verdict::Remove, _)) => true,
            Some((Verdict::CheckInstalled, package)) => {
                // Unreadable: nothing is removed.
                run(core, device, &DevCall::Packages)
                    .await
                    .is_ok_and(|listing| uid_of(&listing, &package).map(|(u, _)| u) != Some(uid))
            }
            _ => false,
        };
        if remove && let Err(e) = remove_uid(core, device, uid).await {
            tracing::warn!(device, details = %e.details, "a stopped app's redirect rules stay");
        }
    }
}

#[cfg(test)]
#[path = "redirect_tests.rs"]
mod tests;
