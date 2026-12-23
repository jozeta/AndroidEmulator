//! The device proxy: one loopback listener per device (the `aemu-proxy`
//! engine), switched on and off at runtime with Android's global
//! `http_proxy` setting, and cleaned up after on every way a device or the
//! app can end.
//!
//! On: identity (the device's, else a default one is made) → on a Research
//! device the certificate check-then-inject → the identity's issuer (a
//! revoked one is refused) → the listener → `http_proxy` = `10.0.2.2:<port>`
//! → the QUIC block on a Research device when the setting says so. Off:
//! the three proxy settings deleted, the QUIC block removed, the listener
//! stopped. Off is sent on Disable, window close, a stop request and quit
//! (bounded, then the app goes on); when a device exits or is lost, its
//! listener is stopped (no MITM listener outlives its device).
//!
//! Before each value is written, a marker `<data>/proxy/<avd-id>` (0600)
//! notes it; it goes after a confirmed clear. When a device comes up with
//! the proxy off, its value is cleared only when it equals the marker (a
//! stale value from a crash cuts the device off the network); any other
//! `10.0.2.2:<n>` (a researcher's own Burp, say) is left alone with a
//! notice. Off is `http_proxy` = `:0` first (Android drops a global proxy
//! at once only for that), then the keys are deleted.
//!
//! One proxy operation at a time per device. Everything a device sends is
//! untrusted: the setting read back is only compared, never shown raw.

use crate::state::{SharedCore, not_running, uerr};
use crate::{Event, certs, devices};
use aemu_avd::DeviceKind;
use aemu_emulator::RunState;
use aemu_proxy::{
    AcceptEvent, BlindSince, CredentialMode, FlowId, FlowStore, ProxyEngine, Side, UpstreamConfig,
};
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;

/// What a device's apps can reach on this computer through `10.0.2.2`
/// (the host's loopback as the emulator's guest sees it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostIsolation {
    /// The app's private services (the adb server, the emulator consoles
    /// and gRPC ports) are refused; other host services can be reached.
    Blocked,
    /// While the proxy is on: only the device's own proxy listener (two
    /// ports while it moves) can be reached.
    ListenerOnly(Vec<u16>),
    /// No rule could be set: why (a Play Store device has no root; root or
    /// iptables failed). Apps on the device may reach the private services.
    Unavailable(String),
}

/// A proxy command for one device (`Command::Proxy`). The upstream proxy is
/// part of the settings (`UpdateSettings`), not a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyCommand {
    /// Switch the device (AVD id) onto its own listener; answered with
    /// `Event::ProxyState`.
    Enable(String),
    /// Switch the device off the proxy and stop its listener.
    Disable(String),
    /// Block or allow QUIC (UDP 443) while the proxy is on (Research
    /// devices only; root).
    SetQuicBlock { device: String, on: bool },
    /// Forget every recorded flow.
    Clear,
    /// Decode a stored gzip or deflate body into a second copy (capped like
    /// the body); answered with `Event::BodyDecoded`, or a
    /// `ProxyState` with the error.
    DecodeBody { id: FlowId, side: Side },
    /// Write the flows `ids` of the store shown (live or a loaded session)
    /// as a HAR file at `dest` (a path the user chose; an existing file is
    /// replaced whole). `epoch` is the store's `version().0` the flows were
    /// checked against: when the store shown has another one when the file
    /// is written (another store, or cleared), nothing is written and the
    /// error says [`TRAFFIC_CHANGED_EXPORT`]. See [`HarCredentials`] for
    /// what happens to credentials. Runs on a blocking worker; answered
    /// with `Event::Saved` ([`SAVED_HAR`], or [`SAVED_HAR_LEFT_OUT`]), or
    /// a `ProxyState` with the error.
    ExportHar {
        ids: Vec<FlowId>,
        credentials: HarCredentials,
        epoch: u64,
        dest: PathBuf,
    },
    /// Save every flow of the store shown as a traffic session at `dest`
    /// (a new file: an existing one is an error, never replaced). `epoch`
    /// as for `ExportHar` (the error then says [`TRAFFIC_CHANGED_SAVE`]).
    /// `traces_of`: save Frida traces with the flows (format 3 attachments,
    /// as recorded); `None` saves none. With the live traffic shown, the
    /// traces recorded on that device (AVD id); with a session open, that
    /// session's own traces (with their origin), never a device's. Traces
    /// that don't fit the session's caps are left out, never failing the
    /// save. Answered with `Event::Saved` (then, when traces were left out,
    /// `Event::ProxyNotice` for that device with [`crate::left_out_note`]),
    /// or `Event::Error`.
    SaveSession {
        epoch: u64,
        dest: PathBuf,
        traces_of: Option<String>,
    },
    /// Load a traffic session file (untrusted) into a read-only store and
    /// show it instead of the live one (which keeps recording); a session
    /// shown before is closed. Its traces are added to the trace store as
    /// read-only "From <file>" traces (see `TraceStore::load_attachments`).
    /// Answered with `Event::SessionLoaded`, or `Event::Error` (the store
    /// shown stays, and no trace is added).
    LoadSession(PathBuf),
    /// Show the live store again; the loaded session's files go.
    CloseSession,
    /// Turn Remove HSTS on or off for the device: its proxy deletes every
    /// `Strict-Transport-Security` header from responses (on only while
    /// the proxy is on; never saved). Answered with `Event::RemoveHsts`.
    SetStripHsts { device: String, on: bool },
    /// Stop Chrome and remove the HSTS list it learned (Research devices
    /// only; root). Answered with `Event::ChromeHsts`.
    ForgetChromeHsts { device: String },
    /// Search the bodies and headers of the store shown for the content
    /// tokens (`body:`, `header:`, `req:`, `res:`) of `query`, for window
    /// `window` (its device's AVD id): its earlier search ends. A query
    /// without them only ends it. Progress comes as
    /// `Event::SearchProgress`; the results from
    /// `CoreHandle::flow_search`.
    Search { window: String, query: String },
    /// Stop window `window`'s search; what it found so far stays.
    StopSearch { window: String },
    /// Write the findings of the store shown (of `device`'s flows, or
    /// every device's) as a Markdown report at `dest` (a path the user
    /// chose; an existing file is replaced whole). `epoch` is the store
    /// epoch the findings were shown for (`FindingsSnapshot::epoch`): when
    /// another store is shown, nothing is written and the error says
    /// [`TRAFFIC_CHANGED_SAVE`]. The report quotes no value (see
    /// `findings_report`). Runs on a blocking worker; answered with
    /// `Event::Saved` ([`SAVED_FINDINGS`]), or `Event::Error`
    /// ([`FINDINGS_SAVE_FAILED`]).
    ExportFindings {
        epoch: u64,
        device: Option<String>,
        /// The Flows filter shown, when one is on: its text and the flows
        /// that pass it. Only those flows are reported, and the file
        /// starts with a `Filter:` line.
        filter: Option<(String, Vec<FlowId>)>,
        dest: PathBuf,
    },
    /// Write the endpoint map of the store shown (of `device`'s flows, or
    /// every device's) as Markdown at `dest`, with the findings counted
    /// per endpoint. `epoch` is the store epoch the map was shown for (as
    /// for `ExportFindings`; the error then says [`TRAFFIC_CHANGED_SAVE`]).
    /// Answered with `Event::Saved` ([`SAVED_ENDPOINTS`]), or `Event::Error`
    /// ([`ENDPOINTS_SAVE_FAILED`]).
    ExportEndpoints {
        epoch: u64,
        device: Option<String>,
        /// The Map view's grouping: the file follows it.
        grouping: crate::endpoints::MapGrouping,
        /// The Flows filter shown, as for `ExportFindings`.
        filter: Option<(String, Vec<FlowId>)>,
        dest: PathBuf,
    },
}

/// How a HAR export treats credentials (headers such as `Authorization`
/// and what the secret rules flag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarCredentials {
    /// The user chose "Without credentials": masked, and bodies that can't
    /// be checked are left out.
    Redact,
    /// The check before the save dialog found none, so nobody was asked.
    /// Checked again on the flows written: written masked as `Redact`
    /// (the same file when there are none), and said when some were found.
    NoneFound,
    /// The user chose "Include them": written as recorded.
    Include,
}

/// The settings keys a proxy can be in. `http_proxy` is ours; the others
/// are what Android writes for a global proxy (also when it applies ours).
const PROXY_KEYS: [&str; 4] = [
    "http_proxy",
    "global_http_proxy_host",
    "global_http_proxy_port",
    "global_http_proxy_exclusion_list",
];
/// The value that makes Android drop its global proxy at once (deleting
/// the key alone takes effect only at the next boot).
const CLEAR_VALUE: &str = ":0";
/// A marker holds one short value.
const MAX_MARKER: u64 = 128;
/// The host loopback as the emulator's guest sees it.
const HOST_FROM_GUEST: &str = "10.0.2.2";
/// Off on quit, window close and stop request waits at most this long.
pub(crate) const OFF_LIMIT: Duration = Duration::from_secs(3);
/// `FlowsChanged` comes at most this often.
const FLOWS_EVERY: Duration = Duration::from_millis(100);
/// How long a stopping store may take to remove its spill folder.
const STORE_SHUTDOWN: Duration = Duration::from_secs(3);
/// The Decisions text for QUIC on a Play Store device.
pub const QUIC_NEEDS_ROOT: &str = "Needs root. Apps that honour the proxy setting don't use QUIC through it; others may bypass the proxy.";
/// The title of the error when a body couldn't be decoded (a `ProxyState`
/// error: the Traffic tab shows it in the inspector).
pub const DECODE_FAILED: &str = "Couldn't decode the body";
/// The title of the error when a HAR export failed (a `ProxyState` error:
/// the Traffic tab shows it by its Export control).
pub const HAR_EXPORT_FAILED: &str = "Couldn't export the HAR file";
/// The title of the error when a session couldn't be saved (`Event::Error`).
pub const SESSION_SAVE_FAILED: &str = "Couldn't save the traffic session";
/// The title of the error when a session couldn't be opened (`Event::Error`).
pub const SESSION_OPEN_FAILED: &str = "Couldn't open the traffic session";
/// `Event::Saved`'s `what` for a HAR export.
pub const SAVED_HAR: &str = "HAR file";
/// `Event::Saved`'s `what` for a HAR export without an explicit choice
/// that found credentials when written: they were left out.
pub const SAVED_HAR_LEFT_OUT: &str =
    "HAR file (credentials that appeared after the check were left out)";
/// Said with [`SAVED_HAR_LEFT_OUT`] by the control that exported.
pub const CREDENTIALS_LEFT_OUT: &str = "Credentials appeared after the check; they were left out";
/// Why a HAR export was refused: the store shown is not the one checked.
pub const TRAFFIC_CHANGED_EXPORT: &str = "The traffic changed; export again";
/// Why a session save was refused: the store shown is not the one chosen.
pub const TRAFFIC_CHANGED_SAVE: &str = "The traffic changed; save again";
/// `Event::Saved`'s `what` for a saved traffic session.
pub const SAVED_SESSION: &str = "Traffic session";
/// `Event::Saved`'s `what` for a saved findings report.
pub const SAVED_FINDINGS: &str = "Findings report";
/// The title of the error when a findings report couldn't be saved
/// (`Event::Error`).
pub const FINDINGS_SAVE_FAILED: &str = "Couldn't save the findings report";
/// `Event::Saved`'s `what` for a saved endpoint map.
pub const SAVED_ENDPOINTS: &str = "Endpoint map";
/// The title of the error when an endpoint map couldn't be saved
/// (`Event::Error`).
pub const ENDPOINTS_SAVE_FAILED: &str = "Couldn't save the endpoint map";
/// A loaded session's spill folder in `<data>/tmp`: this and random hex.
pub(crate) const SESSION_PREFIX: &str = "session-";

/// `10.0.2.2:<1..=65535>`: a proxy value this app writes (of this run or
/// an earlier one).
pub fn is_our_proxy_value(v: &str) -> bool {
    v.strip_prefix("10.0.2.2:").is_some_and(|port| {
        (1..=5).contains(&port.len())
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|p| p != 0)
    })
}

fn proxy_value(port: u16) -> String {
    format!("{HOST_FROM_GUEST}:{port}")
}

/// A device whose proxy is on in this run.
#[derive(Debug, Clone)]
struct On {
    port: u16,
    /// The new listener's port while the device moves to it.
    moving_to: Option<u16>,
    identity: String,
    /// `None` on a Play Store device (no QUIC switch); else whether the
    /// block is on.
    quic: Option<bool>,
}

/// The store the UI is shown and its epoch (a new one for each store).
pub(crate) type Shown = Arc<Mutex<(Arc<FlowStore>, u64)>>;

/// The proxy part of the core.
pub(crate) struct Proxy {
    engine: ProxyEngine,
    live: Arc<FlowStore>,
    shown: Shown,
    devices: Mutex<HashMap<String, On>>,
    ops: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Quit has begun: no device is switched on any more.
    closing: AtomicBool,
    /// Something may have changed the flows while no proxy is on.
    wake: Notify,
    accept_rx: Mutex<Option<tokio::sync::mpsc::Receiver<AcceptEvent>>>,
    /// `<data>/proxy`: one marker per device with the value last written.
    markers: PathBuf,
    /// Where a loaded session's store spills (`session-<random>`).
    tmp: PathBuf,
    /// One session load or close at a time.
    session_op: tokio::sync::Mutex<()>,
    /// The host isolation each device has now, and the devices whose
    /// failure was logged already (once per reason).
    isolation: Mutex<HashMap<String, HostIsolation>>,
    warned: Mutex<HashMap<String, String>>,
    /// The devices with Intercept on (see `intercept`).
    pub(crate) intercept: crate::intercept::Switches,
    /// Match & Replace's master switch (see `rules`).
    pub(crate) rules: crate::rules::Switch,
    /// Each window's body search.
    pub(crate) searches: Arc<crate::flowsearch::Searches>,
    /// Each window's Repeater sends.
    pub(crate) repeaters: Arc<crate::repeater::Repeaters>,
    /// Each window's Intruder run.
    pub(crate) intruders: Arc<crate::intruder::Intruders>,
    /// The passive findings of the store shown.
    pub(crate) findings: Arc<crate::findings::Findings>,
    /// The highlight words' matches in the store shown.
    pub(crate) highlights: Arc<crate::highlights::TrafficMatcher>,
    /// Each device's per-app redirects (M7 F21; memory only).
    pub(crate) redirects: crate::redirect::Redirects,
}

impl Proxy {
    /// The engine (no listener yet, a direct upstream until the settings
    /// are applied in [`apply_upstream`]) and its live store, spilling into
    /// a new private folder under `tmp`.
    pub(crate) fn new(tmp: &Path, markers: PathBuf) -> Proxy {
        let live = Arc::new(FlowStore::new(
            tmp.join(format!("flows-{}", run_id())),
            aemu_proxy::StoreLimits::default(),
        ));
        let (engine, accept_rx) = ProxyEngine::new(Arc::clone(&live), UpstreamConfig::default());
        let shown = Arc::new(Mutex::new((Arc::clone(&live), crate::state::next_epoch())));
        Proxy {
            engine,
            live,
            shown,
            devices: Mutex::default(),
            ops: Mutex::default(),
            closing: AtomicBool::new(false),
            wake: Notify::new(),
            accept_rx: Mutex::new(Some(accept_rx)),
            markers,
            tmp: tmp.to_path_buf(),
            session_op: tokio::sync::Mutex::new(()),
            isolation: Mutex::default(),
            warned: Mutex::default(),
            intercept: crate::intercept::Switches::default(),
            rules: crate::rules::Switch::default(),
            searches: Arc::default(),
            repeaters: Arc::default(),
            intruders: Arc::default(),
            findings: Arc::default(),
            highlights: Arc::default(),
            redirects: crate::redirect::Redirects::default(),
        }
    }

    /// The engine's Intercept hub (held items of every device).
    pub(crate) fn hub(&self) -> Arc<aemu_proxy::InterceptHub> {
        self.engine.intercept()
    }

    /// Stops the device's current listener from holding (see
    /// `ProxyEngine::start_draining`).
    pub(crate) fn start_draining(&self, device: &str) {
        self.engine.start_draining(device);
    }

    /// The live flow store (the proxy records into it).
    pub(crate) fn live_store(&self) -> Arc<FlowStore> {
        Arc::clone(&self.live)
    }

    /// Whether quit has begun.
    pub(crate) fn closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    pub(crate) fn bound_ports(&self) -> aemu_proxy::BoundPorts {
        self.engine.bound_ports()
    }

    pub(crate) fn shown(&self) -> Shown {
        Arc::clone(&self.shown)
    }

    fn shown_store(&self) -> Arc<FlowStore> {
        Arc::clone(&lock(&self.shown).0)
    }

    fn devices(&self) -> MutexGuard<'_, HashMap<String, On>> {
        lock(&self.devices)
    }

    fn is_on(&self, device: &str) -> bool {
        self.devices().contains_key(device)
    }

    /// One proxy operation at a time per device.
    pub(crate) fn op_lock(&self, device: &str) -> Arc<tokio::sync::Mutex<()>> {
        lock(&self.ops)
            .entry(device.to_owned())
            .or_default()
            .clone()
    }

    /// The Match & Replace rules every listener applies (`None`: none).
    pub(crate) fn set_rules(&self, rules: Option<Arc<aemu_proxy::RuleSet>>) {
        self.engine.set_rules(rules);
    }

    /// Sends one request through the engine (see `ProxyEngine::send`).
    pub(crate) fn send(
        &self,
        req: aemu_proxy::SendRequest,
    ) -> impl Future<Output = Result<aemu_proxy::SendResult, aemu_proxy::SendError>>
    + Send
    + 'static
    + use<> {
        self.engine.send(req)
    }

    /// The engine (tests: loopback servers).
    #[cfg(test)]
    pub(crate) fn engine(&self) -> &ProxyEngine {
        &self.engine
    }

    /// The store the UI is shown now (live or a loaded session).
    pub(crate) fn shown_now(&self) -> Arc<FlowStore> {
        self.shown_store()
    }

    /// Turns Remove HSTS on or off for `device`; `true` when it changed.
    pub(crate) fn set_strip_hsts(&self, device: &str, on: bool) -> bool {
        self.engine.set_strip_hsts(device, on)
    }

    /// Whether Remove HSTS is on for `device`.
    pub(crate) fn strips_hsts(&self, device: &str) -> bool {
        self.engine.hsts_switches().contains(device)
    }

    pub(crate) fn hsts_switches(&self) -> aemu_proxy::HstsSwitches {
        self.engine.hsts_switches()
    }

    pub(crate) fn register_check(&self, nonce: &str) -> tokio::sync::oneshot::Receiver<()> {
        self.engine.register_check(nonce)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 16 lower-hex digits from the system's CSPRNG (the process id and time
/// if it fails, which only makes the folder name less unique).
pub(crate) fn random_hex() -> String {
    let mut bytes = [0u8; 8];
    if aws_lc_rs::rand::fill(&mut bytes).is_err() {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        return format!("{:08x}{t:08x}", std::process::id());
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run_id() -> String {
    random_hex()
}

/// Is the device running (its proxy can be switched)?
fn running(core: &SharedCore, device: &str) -> bool {
    core.state_of(device) == RunState::Running
}

fn emit_state(core: &SharedCore, device: &str, error: Option<UserError>) {
    let on = core.proxy.devices().get(device).cloned();
    if let Some(e) = &error {
        tracing::warn!(device, title = %e.title, details = %e.details, "proxy error");
    }
    core.emit(Event::ProxyState {
        device: device.to_owned(),
        on: on.is_some(),
        port: on.as_ref().map(|o| o.port),
        quic_blocked: on.and_then(|o| o.quic),
        error,
    });
}

/// Handles a proxy command (in the background).
pub(crate) fn handle(core: &SharedCore, cmd: ProxyCommand) {
    let c = core.clone();
    match cmd {
        ProxyCommand::Enable(device) => {
            tokio::spawn(async move { enable_now(&c, &device).await.ok() });
        }
        ProxyCommand::Disable(device) => {
            tokio::spawn(async move {
                let r = disable(&c, &device, true).await;
                emit_state(&c, &device, r.err());
            });
        }
        ProxyCommand::SetQuicBlock { device, on } => {
            tokio::spawn(async move {
                let r = set_quic_block(&c, &device, on).await;
                emit_state(&c, &device, r.err());
            });
        }
        ProxyCommand::SetStripHsts { device, on } => {
            tokio::spawn(async move {
                let r = crate::hsts::set(&c, &device, on).await;
                crate::hsts::emit(&c, &device, r.err());
            });
        }
        ProxyCommand::ForgetChromeHsts { device } => {
            tokio::spawn(async move {
                let result = crate::hsts::forget_chrome(&c, &device).await;
                c.emit(Event::ChromeHsts { device, result });
            });
        }
        ProxyCommand::Clear => {
            c.proxy.live.clear();
            c.proxy.wake.notify_one();
        }
        ProxyCommand::DecodeBody { id, side } => {
            let store = c.proxy.shown_store();
            tokio::spawn(async move {
                let s = Arc::clone(&store);
                let r = tokio::task::spawn_blocking(move || decode_body(&s, id, side))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()));
                match r {
                    Ok(()) => c.emit(Event::BodyDecoded { id, side }),
                    Err(why) => {
                        let device = store
                            .detail(id)
                            .map(|d| d.summary.device)
                            .unwrap_or_default();
                        emit_state(
                            &c,
                            &device,
                            Some(uerr(DECODE_FAILED, "The raw body is still shown.", why)),
                        );
                    }
                }
            });
        }
        ProxyCommand::ExportHar {
            ids,
            credentials,
            epoch,
            dest,
        } => {
            let store = c.proxy.shown_store();
            tokio::spawn(async move {
                let first = ids.first().copied();
                match export_har(Arc::clone(&store), ids, credentials, epoch, dest).await {
                    Ok((path, left_out)) => c.emit(Event::Saved {
                        what: if left_out {
                            SAVED_HAR_LEFT_OUT
                        } else {
                            SAVED_HAR
                        }
                        .into(),
                        path,
                    }),
                    Err(why) => {
                        let device = first
                            .and_then(|id| store.detail(id))
                            .map(|d| d.summary.device)
                            .unwrap_or_default();
                        emit_state(
                            &c,
                            &device,
                            Some(uerr(
                                HAR_EXPORT_FAILED,
                                next_step(
                                    &why,
                                    TRAFFIC_CHANGED_EXPORT,
                                    "Check that the folder is writable and has enough space.",
                                ),
                                why,
                            )),
                        );
                    }
                }
            });
        }
        ProxyCommand::SaveSession {
            epoch,
            dest,
            traces_of,
        } => {
            let store = c.proxy.shown_store();
            // The live traffic saves the device's recorded traces; an open
            // session saves its own (loaded) ones.
            let note_device = traces_of.clone();
            let traces = match traces_of {
                None => SaveTraces::None,
                Some(device) if Arc::ptr_eq(&store, &c.proxy.live) => {
                    SaveTraces::Device(Arc::clone(&c.traces), device)
                }
                Some(_) => SaveTraces::Session(Arc::clone(&c.traces)),
            };
            tokio::spawn(async move {
                match save_session_file(store, epoch, dest, traces).await {
                    Ok((path, left_out)) => {
                        c.emit(Event::Saved {
                            what: SAVED_SESSION.into(),
                            path,
                        });
                        if let (Some(device), true) = (note_device, left_out > 0) {
                            c.emit(Event::ProxyNotice {
                                device,
                                message: crate::left_out_note(left_out),
                            });
                        }
                    }
                    Err(why) => c.emit(Event::Error(uerr(
                        SESSION_SAVE_FAILED,
                        next_step(
                            &why,
                            TRAFFIC_CHANGED_SAVE,
                            "Choose a new file name in a folder that is writable and has enough space.",
                        ),
                        why,
                    ))),
                }
            });
        }
        ProxyCommand::LoadSession(src) => {
            tokio::spawn(async move {
                match load_session_into(&c.proxy, &c.traces, src).await {
                    Ok((file, report, traces)) => c.emit(Event::SessionLoaded {
                        file,
                        flows: report.flows,
                        skipped: report.skipped + traces.left_out,
                        traces: traces.traces,
                        trace_lines_skipped: report.trace_lines_skipped + traces.lines_skipped,
                    }),
                    Err(why) => c.emit(Event::Error(uerr(
                        SESSION_OPEN_FAILED,
                        "The traffic shown hasn't changed.",
                        why,
                    ))),
                }
            });
        }
        ProxyCommand::Search { window, query } => {
            if c.proxy.closing() {
                return;
            }
            let weak = Arc::downgrade(&c);
            let emit: crate::flowsearch::Emit = Arc::new(move |w: &str| {
                if let Some(core) = weak.upgrade() {
                    core.emit(Event::SearchProgress {
                        window: w.to_owned(),
                    });
                }
            });
            let searches = Arc::clone(&c.proxy.searches);
            searches.start(&window, &query, c.proxy.shown(), emit);
        }
        ProxyCommand::StopSearch { window } => {
            if c.proxy.searches.stop(&window) {
                c.emit(Event::SearchProgress { window });
            }
        }
        ProxyCommand::ExportFindings {
            epoch,
            device,
            filter,
            dest,
        } => {
            let snap = c.proxy.findings.snapshot();
            let shown = c.proxy.shown();
            tokio::spawn(async move {
                match export_findings(shown, snap, epoch, device, filter, dest).await {
                    Ok(path) => c.emit(Event::Saved {
                        what: SAVED_FINDINGS.into(),
                        path,
                    }),
                    Err(why) => c.emit(Event::Error(uerr(
                        FINDINGS_SAVE_FAILED,
                        next_step(
                            &why,
                            TRAFFIC_CHANGED_SAVE,
                            "Check that the folder is writable and has enough space.",
                        ),
                        why,
                    ))),
                }
            });
        }
        ProxyCommand::ExportEndpoints {
            epoch,
            device,
            grouping,
            filter,
            dest,
        } => {
            let snap = c.proxy.findings.snapshot();
            let shown = c.proxy.shown();
            tokio::spawn(async move {
                match export_endpoints(shown, snap, epoch, device, grouping, filter, dest).await {
                    Ok(path) => c.emit(Event::Saved {
                        what: SAVED_ENDPOINTS.into(),
                        path,
                    }),
                    Err(why) => c.emit(Event::Error(uerr(
                        ENDPOINTS_SAVE_FAILED,
                        next_step(
                            &why,
                            TRAFFIC_CHANGED_SAVE,
                            "Check that the folder is writable and has enough space.",
                        ),
                        why,
                    ))),
                }
            });
        }
        ProxyCommand::CloseSession => {
            tokio::spawn(async move {
                close_session(&c.proxy, &c.traces).await;
                c.emit(Event::FlowsChanged);
            });
        }
    }
}

/// The next step after a failed export: none when it was refused because
/// the traffic changed (the reason says what to do), else `otherwise`.
fn next_step(why: &str, changed: &str, otherwise: &'static str) -> &'static str {
    if why == changed { "" } else { otherwise }
}

/// Saves every flow of `store` as a session at `dest` on a blocking
/// worker, with the traces of `traces` (the store and a device), if given;
/// the path written. Refused when `store` is no longer at `epoch`
/// (cleared, or another store). The error text never quotes flow content.
pub(crate) async fn save_session_file(
    store: Arc<FlowStore>,
    epoch: u64,
    dest: PathBuf,
    traces: SaveTraces,
) -> Result<(PathBuf, usize), String> {
    tokio::task::spawn_blocking(move || {
        if store.version().0 != epoch {
            return Err(TRAFFIC_CHANGED_SAVE.to_owned());
        }
        let ids = store.ids();
        // Within the session's caps: traces that don't fit are left out
        // (counted), never failing the save.
        let (attachments, left_out) = match traces {
            SaveTraces::None => (Vec::new(), 0),
            SaveTraces::Device(traces, device) => traces.attachments(&device),
            SaveTraces::Session(traces) => traces.loaded_attachments(store.version().0),
        };
        aemu_proxy::save_session_with(
            &store,
            &ids,
            &dest,
            aemu_platform::app_version(),
            &attachments,
        )
        .map(|()| (dest, left_out))
        .map_err(|e| e.to_string())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()))
}

/// Which traces a session save carries.
pub(crate) enum SaveTraces {
    None,
    /// The traces recorded on this device (the live traffic is saved).
    Device(Arc<crate::TraceStore>, String),
    /// The open session's own traces, when it is the store saved.
    Session(Arc<crate::TraceStore>),
}

/// Loads the session at `src` (on a blocking worker, its traces too) and
/// shows it with a new epoch; a session shown before is closed and its
/// folder removed, and its traces are replaced by this one's. The file's
/// name, what was loaded and what became of its traces. On an error the
/// store shown and the loaded traces stay.
pub(crate) async fn load_session_into(
    proxy: &Proxy,
    traces: &Arc<crate::TraceStore>,
    src: PathBuf,
) -> Result<(String, aemu_proxy::LoadReport, crate::LoadedTraces), String> {
    let _op = proxy.session_op.lock().await;
    let dir = proxy.tmp.join(format!("{SESSION_PREFIX}{}", random_hex()));
    let file = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = file.clone();
    let traces = Arc::clone(traces);
    let (store, report, loaded) = tokio::task::spawn_blocking(move || {
        let (store, report) = aemu_proxy::load_session(&src, dir)?;
        // Tied to this store: only its re-save carries them.
        let loaded = traces.load_attachments(store.version().0, &name, &report.attachments);
        Ok::<_, aemu_proxy::SessionError>((store, report, loaded))
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    show(proxy, Arc::new(store)).await;
    Ok((file, report, loaded))
}

/// Shows the live store again (nothing happens when it is shown already);
/// the open session's traces go.
pub(crate) async fn close_session(proxy: &Proxy, traces: &crate::TraceStore) {
    let _op = proxy.session_op.lock().await;
    traces.close_loaded();
    if !Arc::ptr_eq(&proxy.shown_store(), &proxy.live) {
        show(proxy, Arc::clone(&proxy.live)).await;
    }
}

/// Makes `store` the one shown, with an epoch never used before; a loaded
/// store shown until now is shut down (its spill folder removed).
async fn show(proxy: &Proxy, store: Arc<FlowStore>) {
    let old = {
        let mut shown = lock(&proxy.shown);
        let old = Arc::clone(&shown.0);
        *shown = (store, crate::state::next_epoch());
        old
    };
    proxy.wake.notify_one();
    if !Arc::ptr_eq(&old, &proxy.live) {
        let done = tokio::task::spawn_blocking(move || old.shutdown(STORE_SHUTDOWN)).await;
        if !matches!(done, Ok(true)) {
            tracing::warn!("a closed session's folder may be left for the next start");
        }
    }
}

/// The thread each test export was written on (by destination).
#[cfg(test)]
static EXPORT_THREADS: Mutex<Vec<(PathBuf, std::thread::ThreadId)>> = Mutex::new(Vec::new());

/// Writes a HAR file of `ids` at `dest` on a blocking worker (the export
/// reads spilled bodies and may be large); the path written, and whether
/// credentials found only now were left out (`NoneFound`). Refused,
/// writing nothing, when `store` is no longer at `epoch`: the ids were
/// checked in a store that was cleared or is not this one.
pub(crate) async fn export_har(
    store: Arc<FlowStore>,
    ids: Vec<FlowId>,
    credentials: HarCredentials,
    epoch: u64,
    dest: PathBuf,
) -> Result<(PathBuf, bool), String> {
    tokio::task::spawn_blocking(move || {
        if store.version().0 != epoch {
            return Err(TRAFFIC_CHANGED_EXPORT.to_owned());
        }
        let (mode, left_out) = match credentials {
            HarCredentials::Include => (CredentialMode::Keep, false),
            HarCredentials::Redact => (CredentialMode::Redact, false),
            // Masked whatever the check says now: a flow may still change
            // between this check and the write.
            HarCredentials::NoneFound => (
                CredentialMode::Redact,
                aemu_proxy::flows_credential_check(&store, &ids, &crate::has_secret).any(),
            ),
        };
        write_har_file(&store, &ids, mode, &dest).map(|()| (dest, left_out))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()))
}

/// Writes the HAR into a new owner-only temporary file next to `dest`,
/// then renames it over `dest` (a link there is replaced, never followed).
/// Blocking. The error text names the file, never flow content.
fn write_har_file(
    store: &FlowStore,
    ids: &[FlowId],
    mode: CredentialMode,
    dest: &Path,
) -> Result<(), String> {
    #[cfg(test)]
    lock(&EXPORT_THREADS).push((dest.to_path_buf(), std::thread::current().id()));
    write_replacing(dest, |out| {
        aemu_proxy::write_har_checked(store, ids, mode, &crate::has_secret, out)
            .map_err(|e| e.to_string())
    })
}

/// The rows of `rows` that `filter` keeps (all without one).
fn filtered(
    mut rows: Vec<aemu_proxy::FlowSummary>,
    filter: &Option<(String, Vec<FlowId>)>,
) -> Vec<aemu_proxy::FlowSummary> {
    if let Some((_, ids)) = filter {
        let keep: std::collections::HashSet<FlowId> = ids.iter().copied().collect();
        rows.retain(|r| keep.contains(&r.id));
    }
    rows
}

/// Characters of a filter quoted at most on an export's first line.
const FILTER_LINE_CHARS: usize = 300;

/// The first line of an export made through a filter: "Filter: `<query>`"
/// (the query plain, one line, capped, without backticks), then a blank
/// line; empty without a filter.
pub fn filter_line(filter: &Option<(String, Vec<FlowId>)>) -> String {
    match filter {
        Some((query, _)) => {
            let plain = crate::sanitize_line(query, false).replace('`', "'");
            let mut q: String = plain.chars().take(FILTER_LINE_CHARS).collect();
            if plain.chars().count() > FILTER_LINE_CHARS {
                q.push('…');
            }
            format!("Filter: `{q}`\n\n")
        }
        None => String::new(),
    }
}

/// Writes the findings of `snap` on the store `shown` (of `device`, or
/// every device; only the flows of `filter` when given) as a Markdown
/// report at `dest` on a blocking worker; the path written. Refused,
/// writing nothing, when the store shown or the findings are no longer of
/// `epoch`.
pub(crate) async fn export_findings(
    shown: Shown,
    snap: Arc<crate::findings::FindingsSnapshot>,
    epoch: u64,
    device: Option<String>,
    filter: Option<(String, Vec<FlowId>)>,
    dest: PathBuf,
) -> Result<PathBuf, String> {
    tokio::task::spawn_blocking(move || {
        let (store, shown_epoch) = lock(&shown).clone();
        if shown_epoch != epoch || snap.epoch != epoch {
            return Err(TRAFFIC_CHANGED_SAVE.to_owned());
        }
        let rows = filtered(all_rows(&store), &filter);
        let md = filter_line(&filter)
            + &crate::findings::findings_report(
                &snap,
                &rows,
                device.as_deref(),
                aemu_platform::app_version(),
            );
        write_replacing(&dest, |out| {
            std::io::Write::write_all(out, md.as_bytes()).map_err(|e| e.to_string())
        })
        .map(|()| dest)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()))
}

/// Every row of `store`, in order.
fn all_rows(store: &aemu_proxy::FlowStore) -> Vec<aemu_proxy::FlowSummary> {
    let mut rows = Vec::new();
    let mut seq = 0;
    loop {
        let pull = store.summaries_since(seq, 2000);
        let full = pull.rows.len() >= 2000;
        seq = pull.next_seq;
        rows.extend(pull.rows);
        if !full {
            break;
        }
    }
    rows
}

/// Writes the endpoint map of the store shown (of `device`'s flows, or
/// every device's; only the flows of `filter` when given) as Markdown at
/// `dest`, grouped as `grouping` says, on a blocking worker; the path
/// written. Refused, writing nothing, when the store shown or the findings
/// are no longer of `epoch`.
pub(crate) async fn export_endpoints(
    shown: Shown,
    snap: Arc<crate::findings::FindingsSnapshot>,
    epoch: u64,
    device: Option<String>,
    grouping: crate::endpoints::MapGrouping,
    filter: Option<(String, Vec<FlowId>)>,
    dest: PathBuf,
) -> Result<PathBuf, String> {
    tokio::task::spawn_blocking(move || {
        let (store, shown_epoch) = lock(&shown).clone();
        if shown_epoch != epoch {
            return Err(TRAFFIC_CHANGED_SAVE.to_owned());
        }
        // Findings are counted only when they are of the store shown.
        let current = snap.epoch == epoch;
        let rows = filtered(all_rows(&store), &filter);
        let map = crate::endpoints::build_map_where(
            &rows,
            grouping,
            &|r| device.as_deref().is_none_or(|d| r.device == d),
            &|id| {
                if current {
                    snap.by_flow.get(&id).map_or(0, Vec::len)
                } else {
                    0
                }
            },
        );
        let mut md = filter_line(&filter) + &crate::endpoints::map_markdown(&map);
        if !current {
            md = md.replacen(
                "# Endpoint map\n",
                "# Endpoint map\n\nFindings counts unavailable.\n",
                1,
            );
        }
        write_replacing(&dest, |out| {
            std::io::Write::write_all(out, md.as_bytes()).map_err(|e| e.to_string())
        })
        .map(|()| dest)
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()))
}

/// Writes a new owner-only temporary file next to `dest` with `write`,
/// then renames it over `dest` (a link there is replaced, never followed).
/// Blocking. The error text names the file, never its content.
pub(crate) fn write_replacing(
    dest: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> Result<(), String>,
) -> Result<(), String> {
    write_private(dest, write, |tmp, dest| {
        // Windows can't rename onto a file that is open elsewhere; the
        // error then says so.
        std::fs::rename(tmp, dest)
    })
}

/// As [`write_replacing`], but the finished temporary file is hard-linked
/// into place: it never replaces anything at `dest`, a link included. On a
/// drive without hard links (FAT, exFAT) the file is made instead with an
/// exclusive create at `dest` (owner-only, never over a file or a link),
/// then filled from the temporary file and synced: it is visible before it
/// is whole, and removed again if that fails.
pub(crate) fn write_new(
    dest: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> Result<(), String>,
) -> Result<(), String> {
    write_new_with(dest, write, |tmp, dest| std::fs::hard_link(tmp, dest))
}

/// [`write_new`] with the hard link made by `link` (tests stand in a drive
/// without links).
fn write_new_with(
    dest: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> Result<(), String>,
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), String> {
    write_private(dest, write, |tmp, dest| {
        let placed = match link(tmp, dest) {
            Err(e) if links_unsupported(&e) => copy_to_new(tmp, dest),
            other => other,
        };
        let _ = std::fs::remove_file(tmp);
        placed
    })
}

/// Whether a hard link failed because the drive has none.
fn links_unsupported(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    // ERROR_INVALID_FUNCTION and ERROR_NOT_SUPPORTED: what Windows says for
    // a hard link on FAT.
    cfg!(windows) && matches!(e.raw_os_error(), Some(1 | 50))
}

/// Copies `from` into a new owner-only file at `dest` (an exclusive create:
/// an existing file or link there is an error, nothing replaced), synced;
/// on a failure after the create, the new file is removed.
fn copy_to_new(from: &Path, dest: &Path) -> std::io::Result<()> {
    let mut out = aemu_platform::create_owner_only_file(dest)?;
    let copied = std::fs::File::open(from)
        .and_then(|mut f| std::io::copy(&mut f, &mut out))
        .and_then(|_| out.sync_all());
    if copied.is_err() {
        drop(out);
        let _ = std::fs::remove_file(dest);
    }
    copied
}

/// An owner-only temporary file beside `dest`, written by `write`, synced,
/// then put in place by `place` (the temporary file is removed on error).
fn write_private(
    dest: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> Result<(), String>,
    place: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), String> {
    let name = dest
        .file_name()
        .ok_or_else(|| format!("{} is not a file name", dest.display()))?;
    let dir = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp = dir.join(format!(".{}.{}.part", name.to_string_lossy(), random_hex()));
    // Owner-only from the start: 0600 on Unix, a protected DACL with only
    // the user on Windows.
    let file = aemu_platform::create_owner_only_file(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mut out = std::io::BufWriter::new(file);
    let written = write(&mut out).and_then(|()| {
        let file = out.into_inner().map_err(|e| e.error().to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        place(&tmp, dest).map_err(|e| format!("{}: {e}", dest.display()))
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Starts the device's listener with `identity`'s issuer on a port the OS
/// assigns: always inside the ephemeral range that host isolation blocks
/// for other devices.
async fn start_listener(core: &SharedCore, device: &str, identity: &str) -> Result<u16, UserError> {
    let title = "Couldn't start the proxy";
    let (issuer, expires) = certs::issuer_for(core, identity).await?;
    core.proxy
        .engine
        .start_listener(device, issuer, expires)
        .await
        .map_err(|e| {
            uerr(
                title,
                "Try again; see Details for the technical cause.",
                e.to_string(),
            )
        })
}

/// A marker's path; `None` for an id that can't be a plain file name.
fn marker_path(dir: &Path, device: &str) -> Option<PathBuf> {
    let plain = !device.is_empty()
        && device.len() <= 128
        && !device.starts_with('.')
        && device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    plain.then(|| dir.join(device))
}

/// Notes `value` as the one this app writes to the device (owner-only,
/// replaced whole by a rename, never written through a link).
fn write_marker(dir: &Path, device: &str, value: &str) -> std::io::Result<()> {
    use std::io::Write;
    let path = marker_path(dir, device).ok_or_else(|| std::io::Error::other("odd device id"))?;
    aemu_platform::ensure_private_dir(dir)?;
    let tmp = dir.join(format!(".{device}.{}", random_hex()));
    let written = aemu_platform::create_private_file(&tmp).and_then(|mut f| {
        f.write_all(value.as_bytes())?;
        f.sync_all()
    });
    let done = written.and_then(|()| std::fs::rename(&tmp, &path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// The value the marker notes: only from a plain file, at most
/// [`MAX_MARKER`] bytes.
fn read_marker(dir: &Path, device: &str) -> Option<String> {
    let path = marker_path(dir, device)?;
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MARKER {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    Some(text.trim().to_owned())
}

fn remove_marker(dir: &Path, device: &str) {
    if let Some(path) = marker_path(dir, device)
        && let Err(e) = std::fs::remove_file(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(device, "proxy marker not removed: {e}");
    }
}

/// Notes the value, then writes it to the device. Without a marker nothing
/// is written (the next start couldn't tell it from a user's own value).
async fn put_ours(
    core: &SharedCore,
    adb: &aemu_adb::Adb,
    serial: &str,
    device: &str,
    port: u16,
) -> Result<(), String> {
    let value = proxy_value(port);
    let (dir, d, v) = (core.proxy.markers.clone(), device.to_owned(), value.clone());
    tokio::task::spawn_blocking(move || write_marker(&dir, &d, &v))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("couldn't note the proxy value: {e}"))?;
    adb.put_global_setting(serial, "http_proxy", &value)
        .await
        .map_err(|e| e.to_string())
}

/// Turns the device's global proxy off: `:0` first (in effect at once),
/// then every proxy key deleted; after a full clear the marker goes. The
/// first error, if any.
async fn clear_proxy(
    core: &SharedCore,
    adb: &aemu_adb::Adb,
    serial: &str,
    device: &str,
) -> Result<(), String> {
    let mut first = adb
        .put_global_setting(serial, "http_proxy", CLEAR_VALUE)
        .await
        .err()
        .map(|e| e.to_string());
    if let Err(e) = delete_proxy_keys(adb, serial).await {
        first.get_or_insert(e);
    }
    match first {
        Some(e) => Err(e),
        None => {
            remove_marker(&core.proxy.markers, device);
            Ok(())
        }
    }
}

/// Deletes every proxy key on the device; the first error, if any.
async fn delete_proxy_keys(adb: &aemu_adb::Adb, serial: &str) -> Result<(), String> {
    let mut first = None;
    for key in PROXY_KEYS {
        if let Err(e) = adb.delete_global_setting(serial, key).await {
            first.get_or_insert_with(|| e.to_string());
        }
    }
    first.map_or(Ok(()), Err)
}

/// `ProxyCommand::Enable`: turns the device's proxy on and sends its state
/// (with the refusal, which is also returned). Whether it switched the
/// proxy on (false: it was on already).
pub(crate) async fn enable_now(core: &SharedCore, device: &str) -> Result<bool, UserError> {
    let r = enable(core, device).await;
    emit_state(core, device, r.as_ref().err().cloned());
    core.proxy.wake.notify_one();
    r
}

async fn enable(core: &SharedCore, device: &str) -> Result<bool, UserError> {
    let lock = core.proxy.op_lock(device);
    let _one = lock.lock().await;
    let title = "Couldn't turn the proxy on";
    if core.proxy.closing.load(Ordering::SeqCst) {
        return Err(uerr(title, "The app is quitting.", ""));
    }
    // Decided under the op lock: on already means this call changed nothing.
    if core.proxy.is_on(device) {
        return Ok(false);
    }
    // Every proxy start begins with Remove HSTS off: a switch left on by a
    // proxy-off that failed half-way must not strip unseen.
    crate::hsts::off(core, device);
    if !running(core, device) {
        return Err(not_running(device));
    }
    let kind = devices::find_avd(core, device)?.meta.kind;
    // Redirect rules an earlier cleanup may have left go first.
    if kind == DeviceKind::Research {
        crate::redirect::sweep_if_marked(core, device).await;
    }
    let identity = certs::ensure_identity(core, device).await?;
    if kind == DeviceKind::Research {
        // A just-made identity must be trusted before the first flow.
        certs::ensure_trusted(core, device).await?;
    }
    let port = start_listener(core, device, &identity).await?;
    // The device may reach its listener before it is told to use it (the
    // base set refuses the ephemeral range the listener is in).
    isolate(core, device, Some(&[port])).await;
    let switched = async {
        let (adb, serial, _) = crate::tools::plain_target(core, device).await?;
        put_ours(core, &adb, &serial, device, port)
            .await
            .map_err(|e| {
                uerr(
                    title,
                    "Wait until the device has fully started, then try again.",
                    e,
                )
            })?;
        Ok::<_, UserError>((adb, serial))
    }
    .await;
    let (adb, serial) = match switched {
        Ok(v) => v,
        Err(e) => {
            core.proxy.engine.stop_listener(device).await;
            isolate(core, device, None).await;
            return Err(e);
        }
    };
    // Quit began or the device went away meanwhile: undo.
    if core.proxy.closing.load(Ordering::SeqCst) || !running(core, device) {
        let _ = clear_proxy(core, &adb, &serial, device).await;
        core.proxy.engine.stop_listener(device).await;
        if running(core, device) {
            isolate(core, device, None).await;
        }
        return Err(uerr(
            title,
            "The device stopped or the app is quitting.",
            "",
        ));
    }
    let research = kind == DeviceKind::Research;
    core.proxy.devices().insert(
        device.to_owned(),
        On {
            port,
            moving_to: None,
            identity: identity.clone(),
            quic: research.then_some(false),
        },
    );
    tracing::info!(device, port, "proxy on");
    // A Rotate, Revoke or new assignment that committed while the device
    // wasn't in the record yet found nothing to refresh: check again now
    // that it is in. The refresh waits for this op lock.
    let still = crate::identity_for(&core.settings(), device) == Some(identity.as_str())
        && certs::is_active_identity(core, &identity).await;
    if !still {
        spawn_refresh(core, device);
    }
    if research && core.settings().proxy.block_quic {
        block_quic(core, device).await?;
    }
    Ok(true)
}

/// Blocks QUIC on a device whose proxy is on (its op lock held). The record
/// says blocked before the attempt, so a block that failed half-way (IPv4
/// in, IPv6 refused) is undone: at once if the unblock works, otherwise
/// when the proxy goes off.
async fn block_quic(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let note = |v: bool| {
        if let Some(on) = core.proxy.devices().get_mut(device) {
            on.quic = Some(v);
        }
    };
    note(true);
    let Err(e) = quic(core, device, true).await else {
        return Ok(());
    };
    if quic(core, device, false).await.is_ok() {
        note(false);
    }
    Err(e)
}

/// Turns the device's proxy off: with `adb`, the device's settings and the
/// QUIC block first (a device that is gone gets only its listener
/// stopped).
///
/// The record (and listener) stay until the device's proxy is cleared: if
/// the clear fails the proxy is still on, with the error. With no record
/// (a run whose record is gone), the device is cleared only when its value
/// is the one the marker notes.
async fn disable(core: &SharedCore, device: &str, adb: bool) -> Result<(), UserError> {
    // Intercept goes off with the proxy; held items are released while
    // their connections are still open.
    crate::intercept::off(core, device);
    let lock = core.proxy.op_lock(device);
    let _one = lock.lock().await;
    // Remove HSTS goes off with the proxy (under the lock, so an `On`
    // waiting for it finds the proxy off).
    crate::hsts::off(core, device);
    // Every redirect of the device ends with its proxy (D21.6), its rules
    // first while the device still answers.
    crate::redirect::proxy_off(core, device, adb && running(core, device)).await;
    let was = core.proxy.devices().get(device).cloned();
    let mut error = None;
    if adb && running(core, device) {
        let title = "Couldn't turn the proxy off on the device";
        let cleared = async {
            let (adb, serial, _) = crate::tools::plain_target(core, device)
                .await
                .map_err(|e| uerr(title, "Turn the proxy off again.", e.details))?;
            let ours = match &was {
                Some(_) => true,
                None => marked_value(core, &adb, &serial, device).await,
            };
            if ours {
                clear_proxy(core, &adb, &serial, device)
                    .await
                    .map_err(|e| uerr(title, "Turn the proxy off again.", e))?;
            }
            Ok::<(), UserError>(())
        }
        .await;
        if let Err(e) = cleared {
            // The proxy stays on, but its redirects are gone: the host
            // isolation no longer lets their pairs through.
            if let Err(why) = reisolate(core, device).await {
                tracing::info!(device, "host isolation not narrowed: {why}");
            }
            return Err(e);
        }
        if was.is_some() {
            isolate(core, device, None).await;
        }
        if was.as_ref().is_some_and(|o| o.quic == Some(true))
            && let Err(e) = quic(core, device, false).await
        {
            // The proxy is off; only the QUIC rules may be left.
            error = Some(e);
        }
    }
    core.proxy.devices().remove(device);
    core.proxy.engine.stop_listener(device).await;
    core.proxy.wake.notify_one();
    if was.is_some() {
        tracing::info!(device, "proxy off");
    }
    error.map_or(Ok(()), Err)
}

/// Whether the device's `http_proxy` is the value the marker notes.
async fn marked_value(core: &SharedCore, adb: &aemu_adb::Adb, serial: &str, device: &str) -> bool {
    let (dir, d) = (core.proxy.markers.clone(), device.to_owned());
    let marker = tokio::task::spawn_blocking(move || read_marker(&dir, &d))
        .await
        .ok()
        .flatten();
    let Some(marker) = marker else {
        return false;
    };
    adb.get_global_setting(serial, "http_proxy")
        .await
        .is_ok_and(|v| v.as_deref() == Some(marker.as_str()))
}

/// Why a Play Store device has no host isolation.
const NO_ISOLATION_PLAY: &str = "Unavailable on Play Store devices (no root): apps on the device can reach this computer's services through 10.0.2.2, including the app's private adb server.";

/// Sets the device's host isolation rules: our private ports refused
/// (`allow_only: None`), or only `allow_only` reachable. Research devices
/// only (root); a failure is recorded as unavailable (logged once) and
/// never fails the caller. Sends `Event::HostIsolation`.
async fn isolate(core: &SharedCore, device: &str, allow_only: Option<&[u16]>) {
    let result = isolation_rules(core, device, allow_only).await;
    record_isolation(core, device, allow_only, result);
}

/// Why the rules weren't set.
enum IsoError {
    /// A Play Store device: no rule is possible.
    Unsupported,
    /// The device didn't answer (adb, root): may work a moment later.
    NotReady(String),
    /// The device answered but refused the rules.
    Failed(String),
    /// The IPv4 rules are set, the IPv6 ones not (no `ip6tables`).
    Ipv6Only(String),
}

/// What a device shows while it boots and no rule is set yet.
const NOT_SET_YET: &str = "Not set yet: the device is starting";

/// Records and sends the state a rule attempt gave (failures logged once
/// per reason).
fn record_isolation(
    core: &SharedCore,
    device: &str,
    allow_only: Option<&[u16]>,
    result: Result<(), IsoError>,
) {
    let state = match result {
        Ok(()) => {
            lock(&core.proxy.warned).remove(device);
            match allow_only {
                Some(ports) => HostIsolation::ListenerOnly(ports.to_vec()),
                None => HostIsolation::Blocked,
            }
        }
        Err(IsoError::Unsupported) => HostIsolation::Unavailable(NO_ISOLATION_PLAY.to_owned()),
        // Never full protection: say which half is missing.
        Err(IsoError::Ipv6Only(why)) => warn_once(
            core,
            device,
            format!("IPv6 rules could not be applied: {why}; IPv4 rules are active"),
        ),
        Err(IsoError::NotReady(why) | IsoError::Failed(why)) => {
            warn_once(core, device, format!("could not apply: {why}"))
        }
    };
    set_isolation(core, device, state);
}

/// `Unavailable(why)`, logged once per reason.
fn warn_once(core: &SharedCore, device: &str, why: String) -> HostIsolation {
    let first =
        lock(&core.proxy.warned).insert(device.to_owned(), why.clone()) != Some(why.clone());
    if first {
        tracing::warn!(device, "host isolation unavailable: {why}");
    }
    HostIsolation::Unavailable(why)
}

fn set_isolation(core: &SharedCore, device: &str, state: HostIsolation) {
    lock(&core.proxy.isolation).insert(device.to_owned(), state.clone());
    core.emit(Event::HostIsolation {
        device: device.to_owned(),
        state,
    });
}

async fn isolation_rules(
    core: &SharedCore,
    device: &str,
    allow_only: Option<&[u16]>,
) -> Result<(), IsoError> {
    let kind = devices::find_avd(core, device)
        .map_err(|e| IsoError::Failed(e.title))?
        .meta
        .kind;
    if kind == DeviceKind::PlayStore {
        return Err(IsoError::Unsupported);
    }
    if !core.knobs.host_isolation {
        return Err(IsoError::Failed("turned off".to_owned()));
    }
    let t = crate::tools::target(core, device)
        .await
        .map_err(|e| IsoError::NotReady(format!("{}: {}", e.title, e.details)))?;
    t.require_root().map_err(|e| IsoError::NotReady(e.title))?;
    // Each redirected uid's transparent pair is let through for that uid
    // only (D21.3, D21.8).
    let owned = core.proxy.redirects.owned_ports(device);
    let args = aemu_adb::host_isolation_owned_args(
        t.adb.port(),
        &[
            aemu_emulator::CONSOLE_PORT_RANGE,
            aemu_emulator::GRPC_PORT_RANGE,
        ],
        allow_only,
        &owned,
    );
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    t.adb
        .shell(&t.serial, &argv)
        .await
        .map(drop)
        .map_err(|e| match e {
            aemu_adb::AdbError::Failed { ref stderr, .. } => {
                match aemu_adb::host_isolation_ipv6_failure(stderr) {
                    Some(why) => IsoError::Ipv6Only(why.to_owned()),
                    None => IsoError::Failed(e.to_string()),
                }
            }
            e => IsoError::NotReady(e.to_string()),
        })
}

/// After a sweep of the redirect rules (the device's lock held): the host
/// isolation is set for the proxy as it is now, with no pair let through
/// (the base set when the proxy is off, as its off sets it).
pub(crate) async fn isolate_after_redirects(core: &SharedCore, device: &str) {
    if is_on(core, device) {
        if let Err(why) = reisolate(core, device).await {
            tracing::info!(device, "host isolation not narrowed: {why}");
        }
    } else if devices::find_avd(core, device).is_ok_and(|a| a.meta.kind == DeviceKind::Research) {
        isolate(core, device, None).await;
    }
}

/// Sets the host isolation rules again for the device's proxy and redirects
/// (its op lock held; a redirect's pair started or stopped). `Err` with the
/// reason when the rules couldn't be set: the old ones may still refuse
/// the pair's ports.
pub(crate) async fn reisolate(core: &SharedCore, device: &str) -> Result<(), String> {
    let Some(ports) = wanted_ports(core, device) else {
        return Ok(());
    };
    let result = isolation_rules(core, device, Some(&ports)).await;
    let outcome = match &result {
        Ok(()) | Err(IsoError::Ipv6Only(_) | IsoError::Unsupported) => Ok(()),
        Err(IsoError::Failed(_)) if !core.knobs.host_isolation => Ok(()),
        Err(IsoError::NotReady(why) | IsoError::Failed(why)) => Err(why.clone()),
    };
    record_isolation(core, device, Some(&ports), result);
    outcome
}

/// The rule set the device's proxy state calls for (under its op lock).
fn wanted_ports(core: &SharedCore, device: &str) -> Option<[u16; 1]> {
    core.proxy.devices().get(device).map(|o| [o.port])
}

/// Whether `serial` still is this run of `device`.
async fn same_run(core: &SharedCore, device: &str, serial: &str, generation: u64) -> bool {
    crate::tools::plain_target(core, device)
        .await
        .is_ok_and(|(_, s, g)| s == serial && g == generation)
}

/// The first rules of a Research device that comes up, as soon as adbd
/// answers (before boot completes: apps can run before then). Tries every
/// second until set, refused, the boot completes or `deadline`. Whether
/// they were set, and the last reason if not.
async fn isolate_early(
    core: &SharedCore,
    adb: &aemu_adb::Adb,
    device: &str,
    serial: &str,
    generation: u64,
    deadline: tokio::time::Instant,
) -> (bool, Option<String>) {
    let mut last;
    loop {
        {
            let lock = core.proxy.op_lock(device);
            let _one = lock.lock().await;
            if !same_run(core, device, serial, generation).await {
                return (false, None);
            }
            let ports = wanted_ports(core, device);
            let allow = ports.as_ref().map(|p| &p[..]);
            match isolation_rules(core, device, allow).await {
                Ok(()) => {
                    record_isolation(core, device, allow, Ok(()));
                    return (true, None);
                }
                Err(IsoError::NotReady(why)) => last = Some(why),
                Err(partial @ IsoError::Ipv6Only(_)) => {
                    // The IPv4 set is in: nothing better comes from waiting.
                    record_isolation(core, device, allow, Err(partial));
                    return (true, None);
                }
                Err(other) => {
                    record_isolation(core, device, allow, Err(other));
                    return (false, None);
                }
            }
        }
        let booted = adb
            .shell(serial, &["getprop", "sys.boot_completed"])
            .await
            .is_ok_and(|v| v.trim() == "1");
        if booted || tokio::time::Instant::now() >= deadline {
            return (false, last);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Runs the QUIC script (root; Research devices only).
async fn quic(core: &SharedCore, device: &str, on: bool) -> Result<(), UserError> {
    let title = if on {
        "Couldn't block QUIC"
    } else {
        "Couldn't unblock QUIC"
    };
    let t = crate::tools::target(core, device).await?;
    t.require_root()?;
    let args = aemu_adb::quic_block_args(on);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    t.adb.shell(&t.serial, &argv).await.map_err(|e| {
        uerr(
            title,
            "The proxy still works; apps may use QUIC around it.",
            e.to_string(),
        )
    })?;
    Ok(())
}

async fn set_quic_block(core: &SharedCore, device: &str, on: bool) -> Result<(), UserError> {
    let lock = core.proxy.op_lock(device);
    let _one = lock.lock().await;
    if devices::find_avd(core, device)?.meta.kind == DeviceKind::PlayStore {
        return Err(uerr(
            "QUIC can't be blocked on a Play Store device",
            QUIC_NEEDS_ROOT,
            "",
        ));
    }
    if !core.proxy.is_on(device) {
        return Err(uerr(
            "QUIC is blocked only while the proxy is on",
            "Turn the proxy on first.",
            "",
        ));
    }
    if on {
        return block_quic(core, device).await;
    }
    quic(core, device, false).await?;
    if let Some(o) = core.proxy.devices().get_mut(device) {
        o.quic = Some(false);
    }
    Ok(())
}

/// Off before the device stops or its window closes: at most
/// [`OFF_LIMIT`], then the listener is stopped regardless.
pub(crate) async fn off_bounded(core: &SharedCore, device: &str) {
    crate::intercept::off(core, device);
    crate::hsts::off(core, device);
    if !core.proxy.is_on(device) {
        return;
    }
    match tokio::time::timeout(OFF_LIMIT, disable(core, device, true)).await {
        Ok(r) => emit_state(core, device, r.err()),
        Err(_) => {
            tracing::warn!(device, "turning the proxy off took too long");
            core.proxy.devices().remove(device);
            // Its redirects end too, without waiting for the device's lock.
            crate::redirect::abandon(core, device);
            core.proxy.engine.stop_listener(device).await;
            emit_state(core, device, None);
        }
    }
}

/// Whether the device's proxy is on in this run.
pub(crate) fn is_on(core: &SharedCore, device: &str) -> bool {
    core.proxy.is_on(device)
}

/// Records the device's proxy as on with a listener on `port` (tests: no
/// listener or device change).
#[cfg(test)]
pub(crate) fn test_on(core: &SharedCore, device: &str, port: u16) {
    core.proxy.devices().insert(
        device.to_owned(),
        On {
            port,
            moving_to: None,
            identity: String::new(),
            quic: Some(false),
        },
    );
}

/// Drops the device's proxy record (tests: a proxy-off's time-out branch).
#[cfg(test)]
pub(crate) fn test_off(core: &SharedCore, device: &str) {
    core.proxy.devices().remove(device);
}

/// What `window_closed` saw of the device's running reopen, per data
/// folder (tests only).
#[cfg(test)]
pub(crate) static WINDOW_CLOSED_SEEN: Mutex<
    Vec<(PathBuf, Option<crate::workspace::CancelReason>)>,
> = Mutex::new(Vec::new());

/// The device's window closed: its body search, Repeater sends and
/// Intruder run end, Intercept goes off at once, its proxy in the
/// background.
pub(crate) fn window_closed(core: &SharedCore, device: &str) {
    #[cfg(test)]
    WINDOW_CLOSED_SEEN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((
            core.paths.root.clone(),
            core.open_workspaces.reopens.running_cancel(device),
        ));
    core.proxy.searches.close(device);
    core.proxy.repeaters.close(device);
    core.proxy.intruders.close(device);
    crate::intercept::off(core, device);
    crate::hsts::off(core, device);
    if core.proxy.is_on(device) {
        let (c, d) = (core.clone(), device.to_owned());
        tokio::spawn(async move { off_bounded(&c, &d).await });
    }
}

/// The device exited or was lost: its listener stops at once (then the
/// record goes, after an operation that may be running).
pub(crate) fn device_gone(core: &SharedCore, device: &str) {
    // Released before the listener stops.
    crate::intercept::off(core, device);
    crate::hsts::off(core, device);
    let (c, d) = (core.clone(), device.to_owned());
    tokio::spawn(async move {
        c.proxy.engine.stop_listener(&d).await;
        let was_on = c.proxy.is_on(&d);
        let _ = disable(&c, &d, false).await;
        if was_on {
            emit_state(&c, &d, None);
        }
    });
}

/// Quit: no new proxy or Intercept; every held item is released, every
/// device with the proxy on is switched off (together at most
/// [`OFF_LIMIT`]), then every listener stops.
pub(crate) async fn quit(core: &SharedCore) {
    core.proxy.closing.store(true, Ordering::SeqCst);
    // Together, so their waits overlap (each at most its own limit).
    tokio::join!(
        core.proxy.searches.quit(),
        core.proxy.findings.quit(),
        core.proxy.highlights.quit()
    );
    core.proxy.repeaters.quit().await;
    core.proxy.intruders.quit().await;
    // Every held item is released before any listener stops.
    crate::intercept::quit(core);
    let on: Vec<String> = core.proxy.devices().keys().cloned().collect();
    let offs = on.iter().map(|d| disable(core, d, true));
    if tokio::time::timeout(OFF_LIMIT, futures::future::join_all(offs))
        .await
        .is_err()
    {
        tracing::warn!("turning the proxies off took too long");
    }
    for d in on {
        core.proxy.devices().remove(&d);
        crate::redirect::abandon(core, &d);
        core.proxy.engine.stop_listener(&d).await;
    }
}

/// At exit: the live store's spill folder goes, and a loaded session's
/// (blocking, bounded).
pub(crate) async fn shutdown_store(core: &SharedCore) {
    close_session(&core.proxy, &core.traces).await;
    let store = Arc::clone(&core.proxy.live);
    let done = tokio::task::spawn_blocking(move || store.shutdown(STORE_SHUTDOWN)).await;
    if !matches!(done, Ok(true)) {
        tracing::warn!("the flow store's folder may be left for the next start");
    }
}

/// A device came up (start, attach, snapshot load): a stale proxy value of
/// ours is deleted; an enabled proxy is put back and its QUIC block
/// re-applied (a snapshot brings its own settings and no iptables rules).
pub(crate) fn on_device_up(core: &SharedCore, device: &str) {
    let (c, d) = (core.clone(), device.to_owned());
    // Only a proxy that was on when the device came up is restored; one
    // switched on while it was booting was set up just now.
    let was_on = core.proxy.is_on(device);
    tokio::spawn(async move {
        if let Err(e) = device_up(&c, &d, was_on).await {
            tracing::warn!(device = %d, details = %e.details, "proxy check at device-up failed");
        }
    });
}

async fn device_up(core: &SharedCore, device: &str, was_on: bool) -> Result<(), UserError> {
    let research = core.knobs.host_isolation
        && devices::find_avd(core, device).is_ok_and(|a| a.meta.kind == DeviceKind::Research);
    let (adb, serial, generation) = match crate::tools::plain_target(core, device).await {
        Ok(t) => t,
        Err(e) => {
            // No adb: never silently without rules (a device that went
            // away meanwhile needs no state).
            if research && running(core, device) {
                let why = [e.title.as_str(), e.details.as_str()]
                    .iter()
                    .filter(|p| !p.is_empty())
                    .copied()
                    .collect::<Vec<_>>()
                    .join(": ");
                record_isolation(core, device, None, Err(IsoError::NotReady(why)));
            }
            return Err(e);
        }
    };
    let deadline = tokio::time::Instant::now() + core.knobs.boot_timeout;
    let mut applied = false;
    let mut early_why = None;
    if research {
        // Rules live in the kernel: set them first thing, then again
        // after boot (the authoritative set).
        set_isolation(
            core,
            device,
            HostIsolation::Unavailable(NOT_SET_YET.to_owned()),
        );
        let (set, last) = isolate_early(core, &adb, device, &serial, generation, deadline).await;
        applied = set;
        if let Some(why) = &last {
            tracing::info!(device, "host isolation not set before boot: {why}");
        }
        early_why = last;
    } else {
        isolate(core, device, None).await;
    }
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    if let Err(e) = adb.wait_boot_completed(&serial, left).await {
        // Never silently without rules: say so.
        if research && !applied && same_run(core, device, &serial, generation).await {
            record_isolation(
                core,
                device,
                None,
                Err(IsoError::NotReady(format!(
                    "the device didn't finish starting ({e}){}; turn the proxy on or restart the device to retry",
                    early_why
                        .map(|w| format!(", last: {w}"))
                        .unwrap_or_default()
                ))),
            );
        }
        return Err(uerr("not booted", "", e.to_string()));
    }
    let lock = core.proxy.op_lock(device);
    let _one = lock.lock().await;
    // The wait can be long: the device may have stopped meanwhile and
    // another one taken its serial. Only the same run goes on.
    if !same_run(core, device, &serial, generation).await {
        tracing::info!(device, "device changed while booting; proxy check skipped");
        return Ok(());
    }
    // Redirect rules of a crash or a snapshot go, and so does any redirect
    // state of the device's earlier run (D21.6).
    let dropped = devices::find_avd(core, device)
        .is_ok_and(|a| a.meta.kind == DeviceKind::Research)
        && crate::redirect::device_up(core, device).await;
    let on = core.proxy.devices().get(device).cloned();
    if on.is_some() && !was_on {
        // Switched on while booting: its rules were set then, with any
        // redirect's pair, which is gone now.
        if dropped && let Err(why) = reisolate(core, device).await {
            tracing::info!(device, "host isolation not narrowed: {why}");
        }
        return Ok(());
    }
    if research {
        let ports = on.as_ref().map(|o| [o.port]);
        isolate(core, device, ports.as_ref().map(|p| &p[..])).await;
    }
    let value = adb
        .get_global_setting(&serial, "http_proxy")
        .await
        .map_err(|e| uerr("can't read http_proxy", "", e.to_string()))?;
    match on {
        None => stale_check(core, &adb, &serial, device, value.as_deref()).await?,
        Some(on) => {
            let want = proxy_value(on.port);
            if value.as_deref() != Some(want.as_str()) {
                put_ours(core, &adb, &serial, device, on.port)
                    .await
                    .map_err(|e| uerr("can't restore http_proxy", "", e))?;
            }
            if on.quic == Some(true)
                && let Err(e) = quic(core, device, true).await
            {
                emit_state(core, device, Some(e));
            }
        }
    }
    Ok(())
}

/// With the proxy off at device-up: a value this app wrote (it equals the
/// marker) is cleared, with the QUIC block of a Research device; any other
/// host proxy is left alone and the user told. A marker that doesn't match
/// is no longer needed.
async fn stale_check(
    core: &SharedCore,
    adb: &aemu_adb::Adb,
    serial: &str,
    device: &str,
    value: Option<&str>,
) -> Result<(), UserError> {
    let dir = core.proxy.markers.clone();
    let d = device.to_owned();
    let marker = tokio::task::spawn_blocking(move || read_marker(&dir, &d))
        .await
        .ok()
        .flatten();
    match (value, marker) {
        (Some(v), Some(m)) if v == m => {
            tracing::info!(device, "clearing a stale proxy of ours");
            clear_proxy(core, adb, serial, device)
                .await
                .map_err(|e| uerr("can't clear the stale proxy", "", e))?;
            let research =
                devices::find_avd(core, device).is_ok_and(|a| a.meta.kind == DeviceKind::Research);
            if research && let Err(e) = quic(core, device, false).await {
                tracing::warn!(device, details = %e.details, "stale QUIC block not removed");
            }
        }
        (value, marker) => {
            if marker.is_some() {
                remove_marker(&core.proxy.markers, device);
            }
            if value.is_some_and(is_our_proxy_value) {
                tracing::info!(device, "a host proxy set outside the app is left alone");
                core.emit(Event::ProxyNotice {
                    device: device.to_owned(),
                    message: "This device uses a proxy on this computer that was set outside the app. It was left as it is.".into(),
                });
            }
        }
    }
    Ok(())
}

/// The identity choices or statuses changed (set default, assign, rotate,
/// revoke, remove): every device with the proxy on whose identity is no
/// longer the one its listener signs with gets a listener with the new one
/// (re-injected first on a Research device); one whose identity can't sign
/// any more is switched off.
pub(crate) fn identities_changed(core: &SharedCore) {
    let on: Vec<String> = core.proxy.devices().keys().cloned().collect();
    for device in on {
        spawn_refresh(core, &device);
    }
}

/// Runs [`refresh_identity`] for `device` in the background.
fn spawn_refresh(core: &SharedCore, device: &str) {
    let (c, device) = (core.clone(), device.to_owned());
    tokio::spawn(async move {
        if let Err(e) = refresh_identity(&c, &device).await {
            emit_state(&c, &device, Some(e));
        }
    });
}

async fn refresh_identity(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let lock = core.proxy.op_lock(device);
    let guard = lock.lock().await;
    let Some(on) = core.proxy.devices().get(device).cloned() else {
        return Ok(());
    };
    let want = crate::identity_for(&core.settings(), device).map(str::to_owned);
    let active = match &want {
        Some(w) => certs::is_active_identity(core, w).await,
        None => false,
    };
    let Some(want) = want.filter(|_| active) else {
        drop(guard);
        let off = disable(core, device, true).await;
        let error = match off {
            Ok(()) => uerr(
                "The proxy is off: the device's certificate identity was revoked or removed",
                "Choose another identity, then turn the proxy on again.",
                "",
            ),
            Err(e) => {
                // A revoked CA never signs again: its listener stops even
                // though the device still points at it. The marker stays,
                // so a later Disable or device-up clears the value.
                let lock = core.proxy.op_lock(device);
                let _one = lock.lock().await;
                core.proxy.devices().remove(device);
                core.proxy.engine.stop_listener(device).await;
                core.proxy.wake.notify_one();
                tracing::warn!(
                    device,
                    "proxy stopped for a revoked identity; device not cleared"
                );
                isolate(core, device, None).await;
                uerr(
                    "The proxy is off: the device's certificate identity was revoked or removed",
                    "The proxy could not be cleared from the device; it has no network until you turn the proxy off again.",
                    e.details,
                )
            }
        };
        emit_state(core, device, Some(error));
        return Ok(());
    };
    if want == on.identity {
        return Ok(());
    }
    if devices::find_avd(core, device)?.meta.kind == DeviceKind::Research {
        // Not the user's choice: a device they stopped trusting on gets
        // nothing (the listener still moves to the new identity).
        certs::refresh_trust(core, device).await?;
    }
    restart_listener(core, device, &want, on.port).await
}

/// Make-before-break restart with `identity`: a new listener on a new port
/// while the old one (on `old_port`, where the device points) keeps
/// running; the device is moved to it, and only then the old one stops.
/// When the new listener or the move fails, the old listener stays and the
/// device and the record are left as they were (with the error).
async fn restart_listener(
    core: &SharedCore,
    device: &str,
    identity: &str,
    old_port: u16,
) -> Result<(), UserError> {
    let title = "Couldn't restart the proxy";
    let keep = "The proxy keeps running as before. Turn it off and on again to retry.";
    let (issuer, expires) = certs::issuer_for(core, identity).await?;
    let standby = core
        .proxy
        .engine
        .start_standby(device, issuer, expires)
        .await
        .map_err(|e| uerr(title, keep, e.to_string()))?;
    let new_port = standby.port();
    // Connections to either port are mapped to their apps while it moves.
    set_moving(core, device, Some(new_port));
    // The new port is reachable before the device is told about it.
    isolate(core, device, Some(&[old_port, new_port])).await;
    let moved = async {
        let (adb, serial, _) = crate::tools::plain_target(core, device).await?;
        if let Err(e) = put_ours(core, &adb, &serial, device, new_port).await {
            // The device still points at the old port: so does the marker.
            let (dir, d, v) = (
                core.proxy.markers.clone(),
                device.to_owned(),
                proxy_value(old_port),
            );
            let _ = tokio::task::spawn_blocking(move || write_marker(&dir, &d, &v)).await;
            return Err(uerr(title, keep, e));
        }
        Ok(())
    }
    .await;
    if let Err(e) = moved {
        // Dropping the standby stops it; the old listener keeps serving.
        drop(standby);
        set_moving(core, device, None);
        isolate(core, device, Some(&[old_port])).await;
        return Err(e);
    }
    // The device uses the new port now; what is held on the old one is
    // released (Intercept stays on) before the old listener stops.
    crate::intercept::release_for_restart(core, device).await;
    let new_port = core.proxy.engine.promote(device, standby).await;
    isolate(core, device, Some(&[new_port])).await;
    if let Some(o) = core.proxy.devices().get_mut(device) {
        o.port = new_port;
        o.moving_to = None;
        identity.clone_into(&mut o.identity);
    }
    tracing::info!(device, port = new_port, "proxy listener restarted");
    emit_state(core, device, None);
    Ok(())
}

/// The engine's upstream from the settings (reads the CA file; blocking).
/// A CA file that can't be used gives a configuration that fails every
/// upstream connection with the reason (fail closed).
fn upstream_config(p: &crate::ProxySettings) -> UpstreamConfig {
    let proxy = match (&p.upstream_host, p.upstream_port) {
        (Some(h), Some(port)) => {
            let h = h
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(h);
            Some((h.to_owned(), port))
        }
        _ => None,
    };
    let extra_roots_pem = p.upstream_ca.as_deref().map(|path| {
        crate::settings::read_upstream_ca(path).unwrap_or_else(|why| {
            tracing::warn!("upstream CA unusable: {why}");
            Vec::new()
        })
    });
    UpstreamConfig {
        proxy,
        extra_roots_pem,
        accept_invalid: p.accept_invalid_upstream,
    }
}

/// Hands the settings' upstream to the engine and restarts every running
/// listener (make-before-break), so no pooled connection keeps the old
/// upstream.
pub(crate) async fn apply_upstream(core: &SharedCore) {
    let settings = core.settings().proxy;
    let cfg = tokio::task::spawn_blocking(move || upstream_config(&settings)).await;
    let Ok(cfg) = cfg else { return };
    core.proxy.engine.set_upstream(cfg);
    let on: Vec<String> = core.proxy.devices().keys().cloned().collect();
    for device in on {
        let lock = core.proxy.op_lock(&device);
        let _one = lock.lock().await;
        // What is current now, under the lock (an operation may have
        // moved or ended it meanwhile).
        let Some(o) = core.proxy.devices().get(&device).cloned() else {
            continue;
        };
        if let Err(e) = restart_listener(core, &device, &o.identity, o.port).await {
            emit_state(core, &device, Some(e));
        }
    }
}

/// Verify through the browser: opens the check page on the device and
/// waits up to `wait` for the proxy to see it. `None`: the proxy is off.
pub(crate) async fn verify(
    core: &SharedCore,
    device: &str,
    wait: Duration,
) -> Option<Result<bool, UserError>> {
    if !core.proxy.is_on(device) {
        return None;
    }
    let nonce = format!("{}{}", random_hex(), random_hex());
    let seen = core.proxy.register_check(&nonce);
    let url = format!("https://{}/{nonce}", aemu_proxy::CHECK_HOST);
    let opened = async {
        let (adb, serial, _) = crate::tools::plain_target(core, device).await?;
        adb.shell(
            &serial,
            &[
                "am",
                "start",
                "-a",
                "android.intent.action.VIEW",
                "-d",
                &url,
            ],
        )
        .await
        .map_err(|e| {
            uerr(
                "Couldn't open the browser on the device",
                "Wait until the device has fully started, then try again.",
                e.to_string(),
            )
        })
    };
    if let Err(e) = opened.await {
        return Some(Err(e));
    }
    Some(Ok(matches!(
        tokio::time::timeout(wait, seen).await,
        Ok(Ok(()))
    )))
}

/// The engine's transparent listener pairs for the redirects (M7 F21,
/// D21.7): held through the core only weakly (the core holds both).
struct EnginePorts(std::sync::Weak<crate::state::Core>);

impl crate::redirect::RedirectPorts for EnginePorts {
    fn start<'a>(
        &'a self,
        device: &'a str,
        uid: u32,
        packages: Vec<String>,
    ) -> crate::redirect::PortsFuture<'a, Result<crate::redirect::PairPorts, UserError>> {
        Box::pin(async move {
            let failed = |details: String| {
                uerr(
                    crate::redirect::REDIRECT_ON_FAILED,
                    "The proxy couldn't take the app's connections. Try again.",
                    details,
                )
            };
            let core = self
                .0
                .upgrade()
                .ok_or_else(|| failed("The app is closing.".to_owned()))?;
            let pair = core
                .proxy
                .engine
                .start_transparent_pair(device, uid, packages)
                .await
                .map_err(|e| failed(e.to_string()))?;
            Ok(crate::redirect::PairPorts {
                tls: pair.tls,
                http: pair.http,
                generation: pair.generation,
            })
        })
    }

    fn stop<'a>(
        &'a self,
        device: &'a str,
        uid: u32,
        generation: u64,
    ) -> crate::redirect::PortsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(core) = self.0.upgrade() {
                core.proxy
                    .engine
                    .stop_transparent_pair(device, uid, generation)
                    .await;
            }
        })
    }
}

/// Hands the redirects the engine's listener pairs, and the engine the
/// check that a transparent connection is the device's emulator's: its
/// other end is a socket of the emulator process the device runs in (the
/// pid of its discovery file), as the normal listener's accepts are tied
/// (`owned_by_device`). Anything else, or a look that can't tell, is no.
pub(crate) fn wire_redirects(core: &SharedCore) {
    let weak = Arc::downgrade(core);
    core.proxy
        .redirects
        .set_ports(Arc::new(EnginePorts(weak.clone())));
    let check: aemu_proxy::PeerCheck = Arc::new(move |device, peer, local| {
        let Some(core) = weak.upgrade() else {
            return false;
        };
        let pid = core.live().get(device).and_then(|l| l.emulator_pid);
        drop(core);
        let Some(pid) = pid else { return false };
        match aemu_platform::net::loopback_peer_owned_by(pid, peer, local) {
            Ok(owned) => owned,
            Err(e) => {
                tracing::debug!("redirected connection owner not looked up: {e}");
                false
            }
        }
    });
    core.proxy.engine.set_peer_check(Some(check));
}

/// Accepts waiting for one device's mapper, at most (more are left without
/// an app).
const ACCEPTS_PER_DEVICE: usize = 1024;

/// Takes the engine's accept events and hands each to its device's mapper
/// (one task per device), which names the app of the connection in the
/// live store (see `uidmap`). Holds the core only weakly: the events end
/// when the core (and its engine) goes.
pub(crate) async fn accept_worker(core: SharedCore) {
    let rx = lock(&core.proxy.accept_rx).take();
    let Some(mut rx) = rx else { return };
    let weak = Arc::downgrade(&core);
    drop(core);
    let mut mappers: HashMap<String, (tokio::sync::mpsc::Sender<Stamped>, BlindSince)> =
        HashMap::new();
    while let Some(event) = rx.recv().await {
        // The device's run as the accept arrives, before any wait: a
        // snapshot load after it is another run (see `uidmap`).
        let run = weak
            .upgrade()
            .and_then(|c| c.live().get(&event.device).map(|l| l.generation));
        let (tx, blind) = mappers.entry(event.device.clone()).or_insert_with(|| {
            let (tx, rx) = tokio::sync::mpsc::channel(ACCEPTS_PER_DEVICE);
            // The engine's slot for the device: its listeners and this
            // queue mark the same one.
            // (No core: the mapper ends at once anyway.)
            let blind = weak
                .upgrade()
                .map(|c| c.proxy.engine.blind_since(&event.device))
                .unwrap_or_default();
            tokio::spawn(map_device(
                weak.clone(),
                event.device.clone(),
                rx,
                blind.clone(),
            ));
            (tx, blind)
        });
        let at = event.at;
        if tx.try_send((event, run)).is_err() {
            // Its device socket has no accept to be counted against: the
            // mapper sees the mark before its next decision.
            blind.mark(at);
            tracing::debug!("too many connections waiting to be mapped; one has no app");
        }
    }
}

/// An accept with the device's run when it arrived.
type Stamped = (AcceptEvent, Option<u64>);

/// Maps one device's accepts in batches: one read of the device (when the
/// gate allows) for everything waiting; each accept is decided once its
/// window has passed.
async fn map_device(
    core: std::sync::Weak<crate::state::Core>,
    device: String,
    mut rx: tokio::sync::mpsc::Receiver<Stamped>,
    blind: BlindSince,
) {
    let mut mapper = crate::uidmap::DeviceMapper::new();
    // A device's kind never changes; it is looked up (a scan of the AVDs)
    // until found.
    let mut research = None;
    loop {
        let due = mapper.next_deadline();
        let mut batch = Vec::new();
        tokio::select! {
            first = rx.recv() => {
                let Some(first) = first else { return };
                if let Some(at) = mapper.next_read(std::time::Instant::now()) {
                    tokio::time::sleep_until(at.into()).await;
                }
                batch.push(first);
                while batch.len() < ACCEPTS_PER_DEVICE
                    && let Ok(e) = rx.try_recv()
                {
                    batch.push(e);
                }
            }
            () = tokio::time::sleep_until(due.unwrap_or_else(std::time::Instant::now).into()),
                if due.is_some() => {}
        }
        let Some(core) = core.upgrade() else { return };
        if research.is_none() {
            research = devices::find_avd(&core, &device)
                .ok()
                .map(|a| a.meta.kind == DeviceKind::Research);
        }
        let runs: HashMap<u64, u64> = batch
            .iter()
            .filter_map(|(e, run)| Some((e.conn, (*run)?)))
            .collect();
        let events: Vec<AcceptEvent> = batch.into_iter().map(|(e, _)| e).collect();
        let mut guest = DeviceGuest {
            core: &core,
            device: &device,
            research: research.unwrap_or(false),
            blind: &blind,
            runs: &runs,
        };
        let store = Arc::clone(&core.proxy.live);
        let now = std::time::Instant::now();
        crate::uidmap::map_accepts(&mut mapper, &mut guest, &store, &device, &events, now).await;
    }
}

/// A running device as the mapper sees it.
struct DeviceGuest<'a> {
    core: &'a SharedCore,
    device: &'a str,
    research: bool,
    /// The device's slot of connections the mapper was never told about.
    blind: &'a BlindSince,
    /// The device's run as each accept of this batch arrived.
    runs: &'a HashMap<u64, u64>,
}

impl crate::uidmap::Guest for DeviceGuest<'_> {
    fn research(&self) -> bool {
        self.research
    }

    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    fn take_blind(&mut self) -> Option<std::time::Instant> {
        self.blind.take()
    }

    fn ports(&self) -> Vec<u16> {
        self.core
            .proxy
            .devices()
            .get(self.device)
            .map(|o| o.moving_to.into_iter().chain([o.port]).collect())
            .unwrap_or_default()
    }

    /// Read as root, under the device's operation lock (never while an
    /// operation restarts adbd or moves the listener).
    /// Whether the read was complete comes with it (a cut or capped read is
    /// not).
    async fn sockets(&mut self) -> Result<(u64, Vec<aemu_adb::GuestSocket>, bool), String> {
        let lock = self.core.proxy.op_lock(self.device);
        let _one = lock.lock().await;
        let t = crate::tools::target(self.core, self.device)
            .await
            .map_err(|e| e.title)?;
        t.require_root().map_err(|e| e.title)?;
        let text = t
            .adb
            .proc_net_tcp(&t.serial)
            .await
            .map_err(|e| e.to_string())?;
        let (sockets, complete) = aemu_adb::parse_guest_sockets_checked(&text);
        Ok((t.generation, sockets, complete))
    }

    fn device_side_open(&self, conn: u64) -> bool {
        self.core.proxy.engine.device_side_open(conn)
    }

    fn accept_run(&self, conn: u64) -> Option<u64> {
        self.runs.get(&conn).copied()
    }

    /// Looked up among the sockets of the emulator process the device runs
    /// in (the pid of its discovery file), on a blocking worker.
    async fn owned_by_device(&mut self, events: &[AcceptEvent]) -> Vec<Option<bool>> {
        let unsure = vec![None; events.len()];
        let pid = self
            .core
            .live()
            .get(self.device)
            .and_then(|l| l.emulator_pid);
        let Some(pid) = pid else { return unsure };
        let ends: Vec<_> = events.iter().map(|e| (e.client, e.local)).collect();
        let looked = tokio::task::spawn_blocking(move || {
            ends.into_iter()
                .map(|(peer, local)| {
                    aemu_platform::net::loopback_peer_owned_by(pid, peer, local)
                        .inspect_err(|e| tracing::debug!("connection owner not looked up: {e}"))
                        .ok()
                })
                .collect()
        })
        .await;
        looked.unwrap_or(unsure)
    }

    async fn packages(&mut self) -> Result<Vec<(String, u32)>, String> {
        let (adb, serial, _) = crate::tools::plain_target(self.core, self.device)
            .await
            .map_err(|e| e.title)?;
        adb.packages_with_uid(&serial)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Notes the port the device's listener is moving to (`None`: done).
fn set_moving(core: &SharedCore, device: &str, port: Option<u16>) {
    if let Some(o) = core.proxy.devices().get_mut(device) {
        o.moving_to = port;
    }
}

/// Sends `Event::FlowsChanged` when the shown store changed, at most every
/// [`FLOWS_EVERY`]. Polls only while a proxy is on; otherwise it waits to
/// be woken.
pub(crate) async fn flows_worker(core: SharedCore) {
    let c = core.clone();
    let version = move || {
        let (store, epoch) = lock(&c.proxy.shown).clone();
        (epoch, store.version())
    };
    let c = core.clone();
    let busy = move || !c.proxy.devices().is_empty();
    let c = core.clone();
    watch_changes(version, busy, &core.proxy.wake, FLOWS_EVERY, move || {
        c.emit(Event::FlowsChanged);
        crate::workspace::flows_changed(&c);
    })
    .await;
}

/// Calls `emit` after `version` changed, looking at most every `every`;
/// while not `busy` it looks only after `wake`.
async fn watch_changes<T: PartialEq>(
    mut version: impl FnMut() -> T,
    mut busy: impl FnMut() -> bool,
    wake: &Notify,
    every: Duration,
    mut emit: impl FnMut(),
) {
    let mut last = version();
    loop {
        if !busy() {
            wake.notified().await;
        }
        tokio::time::sleep(every).await;
        let now = version();
        if now != last {
            last = now;
            emit();
        }
    }
}

/// Notes the first error of the decoder it wraps (to tell a corrupt body
/// from a failed write).
struct Noted<R> {
    inner: R,
    error: Option<String>,
}

impl<R: Read> Read for Noted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf).inspect_err(|e| {
            self.error.get_or_insert_with(|| e.to_string());
        })
    }
}

/// Decodes a stored gzip or deflate body into the store's decoded copy
/// (cut at the body cap: a compression bomb stops there). Blocking.
fn decode_body(store: &FlowStore, id: FlowId, side: Side) -> Result<(), String> {
    let detail = store
        .detail(id)
        .ok_or("The flow is no longer in the store")?;
    let info = match side {
        Side::Request => detail.req_body,
        Side::Response => detail.res_body,
    };
    let encoding = info
        .encoding
        .as_deref()
        .map(|e| e.trim().to_ascii_lowercase())
        .unwrap_or_default();
    // Bytes still queued for the spill writer must be on disk first.
    store.sync();
    let raw = crate::analysis::BodyReader {
        store,
        id,
        side,
        offset: 0,
    };
    let decoder: Box<dyn Read + '_> = match encoding.as_str() {
        "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(raw)),
        "deflate" => {
            let head = store
                .body(id, side, aemu_proxy::BodyForm::Raw, 0, 2)
                .unwrap_or_default();
            if crate::analysis::is_zlib(&head) {
                Box::new(flate2::read::ZlibDecoder::new(raw))
            } else {
                Box::new(flate2::read::DeflateDecoder::new(raw))
            }
        }
        "" | "identity" => return Err("The body isn't compressed".into()),
        other => {
            let shown = aemu_adb::sanitize_line(other, false);
            return Err(format!("Encoded with {shown}; not decoded"));
        }
    };
    let mut noted = Noted {
        inner: decoder,
        error: None,
    };
    let r = store.store_decoded(id, side, &mut noted);
    match (r, noted.error) {
        (Ok(()), _) => Ok(()),
        (Err(_), Some(why)) => Err(format!("The {encoding} body is damaged: {why}")),
        (Err(e), None) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{FlowState, NewFlow, Protocol, StoreLimits, Transport};
    use std::io::Write;
    use std::sync::atomic::AtomicU64;

    fn hello(out: &mut std::io::BufWriter<std::fs::File>) -> Result<(), String> {
        out.write_all(b"hello").map_err(|e| e.to_string())
    }

    /// No `.part` file left beside a destination.
    fn no_parts(dir: &Path) -> bool {
        std::fs::read_dir(dir)
            .unwrap()
            .all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".part"))
    }

    /// Both writers leave an owner-only file (on Windows a protected DACL
    /// with only the user, as `create_owner_only_file` makes it).
    #[test]
    fn written_files_are_owner_only() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a.txt");
        write_replacing(&a, hello).unwrap();
        let b = tmp.path().join("b.txt");
        write_new(&b, hello).unwrap();
        for p in [&a, &b] {
            assert_eq!(std::fs::read(p).unwrap(), b"hello");
            let f = std::fs::File::open(p).unwrap();
            assert!(aemu_platform::is_owner_only(&f).unwrap(), "{}", p.display());
        }
        assert!(no_parts(tmp.path()));
    }

    /// On a drive without hard links, `write_new` makes the file with an
    /// exclusive create at its name instead, and still never replaces
    /// anything there (a file or a link).
    #[test]
    fn write_new_without_hard_links_creates_exclusively() {
        let unsupported = |_: &Path, _: &Path| -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        };
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("out.txt");
        write_new_with(&dest, hello, unsupported).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello");
        let f = std::fs::File::open(&dest).unwrap();
        assert!(aemu_platform::is_owner_only(&f).unwrap());
        assert!(no_parts(tmp.path()));
        // An existing file stays as it was.
        let err = write_new_with(
            &dest,
            |out| out.write_all(b"other").map_err(|e| e.to_string()),
            unsupported,
        )
        .unwrap_err();
        assert!(!err.contains("other"));
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello");
        assert!(no_parts(tmp.path()));
        // Another link error is reported as it is, nothing made.
        let fresh = tmp.path().join("fresh.txt");
        let denied = |_: &Path, _: &Path| -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        assert!(write_new_with(&fresh, hello, denied).is_err());
        assert!(!fresh.exists());
        assert!(no_parts(tmp.path()));
    }

    /// A link at the name is never followed by the fallback.
    #[cfg(unix)]
    #[test]
    fn write_new_fallback_never_writes_through_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target.txt");
        let dest = tmp.path().join("out.txt");
        std::os::unix::fs::symlink(&target, &dest).unwrap();
        let unsupported = |_: &Path, _: &Path| -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        };
        assert!(write_new_with(&dest, hello, unsupported).is_err());
        assert!(!target.exists());
        assert!(no_parts(tmp.path()));
    }

    #[cfg(unix)]
    #[test]
    fn markers_are_private_plain_files_named_by_a_plain_id() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("proxy");
        write_marker(&dir, "Pixel_9", "10.0.2.2:4000").unwrap();
        write_marker(&dir, "Pixel_9", "10.0.2.2:4001").unwrap();
        assert_eq!(
            read_marker(&dir, "Pixel_9").as_deref(),
            Some("10.0.2.2:4001")
        );
        let mode = std::fs::metadata(dir.join("Pixel_9"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // Only the marker is left (no temporary file).
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        for odd in ["", "..", ".x", "a/b", "a b"] {
            assert!(write_marker(&dir, odd, "v").is_err(), "{odd:?}");
            assert_eq!(read_marker(&dir, odd), None);
        }
        // A link under the name is never read.
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::write(&elsewhere, "10.0.2.2:5000").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("Linked")).unwrap();
        assert_eq!(read_marker(&dir, "Linked"), None);
        remove_marker(&dir, "Pixel_9");
        assert_eq!(read_marker(&dir, "Pixel_9"), None);
    }

    #[test]
    fn our_proxy_values_are_recognised() {
        for v in ["10.0.2.2:1", "10.0.2.2:41234", "10.0.2.2:65535"] {
            assert!(is_our_proxy_value(v), "{v}");
        }
        for v in [
            "10.0.2.2:0",
            "10.0.2.2:65536",
            "10.0.2.2:",
            "10.0.2.2",
            "10.0.2.2:+80",
            "10.0.2.2:80 ",
            "10.0.2.20:80",
            "110.0.2.2:80",
            "192.168.1.5:3128",
            ":0",
            "null",
            "",
        ] {
            assert!(!is_our_proxy_value(v), "{v}");
        }
    }

    fn store_with_body(
        dir: &Path,
        limits: StoreLimits,
        encoding: &str,
        body: &[u8],
    ) -> (FlowStore, FlowId) {
        let store = FlowStore::new(dir.join("flows-test"), limits);
        let id = store.begin(
            NewFlow {
                started: time_now(),
                device: "Phone".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: "example.com".into(),
                path: "/".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_proxy::Origin::Device,
            },
            vec![],
        );
        store.respond(
            id,
            200,
            vec![aemu_proxy::Header {
                name: "content-encoding".into(),
                value: encoding.as_bytes().to_vec(),
            }],
        );
        let mut sink = store.body_sink(id, Side::Response);
        for part in body.chunks(16 * 1024) {
            sink.write(part);
        }
        sink.close();
        store.finish(id, FlowState::Complete);
        (store, id)
    }

    fn time_now() -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }

    fn decoded(store: &FlowStore, id: FlowId) -> Vec<u8> {
        store
            .body(
                id,
                Side::Response,
                aemu_proxy::BodyForm::Decoded,
                0,
                1 << 24,
            )
            .unwrap()
    }

    #[test]
    fn decode_of_a_bomb_stops_at_the_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let zeros = vec![0u8; 1024 * 1024];
        for _ in 0..64 {
            gz.write_all(&zeros).unwrap();
        }
        let bomb = gz.finish().unwrap();
        assert!(bomb.len() < 256 * 1024, "{}", bomb.len());
        let limits = StoreLimits {
            max_body: 1024 * 1024,
            ..StoreLimits::default()
        };
        let (store, id) = store_with_body(tmp.path(), limits, "gzip", &bomb);
        decode_body(&store, id, Side::Response).unwrap();
        let info = store.detail(id).unwrap().res_body;
        assert_eq!(info.decoded, Some((1024 * 1024, true)), "cut at the cap");
        assert_eq!(decoded(&store, id).len(), 1024 * 1024);
    }

    #[test]
    fn gzip_and_both_deflate_forms_decode() {
        let tmp = tempfile::tempdir().unwrap();
        let text = b"hello hello hello hello".repeat(50);
        let gz = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&text).unwrap();
            e.finish().unwrap()
        };
        let zlib = {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&text).unwrap();
            e.finish().unwrap()
        };
        let raw = {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(&text).unwrap();
            e.finish().unwrap()
        };
        for (n, (enc, body)) in [("gzip", gz), ("deflate", zlib), ("deflate", raw)]
            .into_iter()
            .enumerate()
        {
            let dir = tmp.path().join(n.to_string());
            let (store, id) = store_with_body(&dir, StoreLimits::default(), enc, &body);
            decode_body(&store, id, Side::Response).unwrap();
            assert_eq!(decoded(&store, id), text, "{enc} #{n}");
        }
    }

    #[test]
    fn unknown_damaged_and_plain_bodies_are_refused_with_a_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, id) =
            store_with_body(&tmp.path().join("a"), StoreLimits::default(), "br", b"x");
        assert_eq!(
            decode_body(&store, id, Side::Response).unwrap_err(),
            "Encoded with br; not decoded"
        );
        let (store, id) = store_with_body(
            &tmp.path().join("b"),
            StoreLimits::default(),
            "identity",
            b"x",
        );
        assert!(
            decode_body(&store, id, Side::Response)
                .unwrap_err()
                .contains("isn't compressed")
        );
        let (store, id) = store_with_body(
            &tmp.path().join("c"),
            StoreLimits::default(),
            "gzip",
            b"not gzip at all",
        );
        let e = decode_body(&store, id, Side::Response).unwrap_err();
        assert!(e.starts_with("The gzip body is damaged"), "{e}");
        assert!(decode_body(&store, FlowId(999), Side::Response).is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn export_har_runs_off_the_runtime() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, id) = store_with_body(tmp.path(), StoreLimits::default(), "", b"hello har");
        let dest = tmp.path().join("out.har");
        let epoch = store.version().0;
        let (path, _) = export_har(
            Arc::new(store),
            vec![id],
            HarCredentials::Include,
            epoch,
            dest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(path, dest);
        let ran_on = lock(&EXPORT_THREADS)
            .iter()
            .find(|(p, _)| *p == dest)
            .map(|(_, t)| *t)
            .unwrap();
        assert_ne!(
            ran_on,
            std::thread::current().id(),
            "written on a blocking worker, not the runtime's thread"
        );
        let text = std::fs::read_to_string(&dest).unwrap();
        assert!(text.starts_with("{\"log\":"), "{text}");
        assert!(text.contains("hello har"));
        let names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("har"))
            .collect();
        assert_eq!(names, ["out.har"], "no temporary file left");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// A flow whose response hasn't come yet.
    fn pending_flow(dir: &Path) -> (Arc<FlowStore>, FlowId) {
        let store = FlowStore::new(dir.join("flows-pending"), StoreLimits::default());
        let id = store.begin(
            NewFlow {
                started: time_now(),
                device: "Phone".into(),
                conn: 1,
                method: "POST".into(),
                scheme: "https".into(),
                host: "example.com".into(),
                path: "/login".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_proxy::Origin::Device,
            },
            vec![],
        );
        (Arc::new(store), id)
    }

    /// The server answers with a session cookie.
    fn answer_with_cookie(store: &FlowStore, id: FlowId) {
        store.respond(
            id,
            200,
            vec![aemu_proxy::Header {
                name: "set-cookie".into(),
                value: b"session=late-cookie-value".to_vec(),
            }],
        );
        store.finish(id, FlowState::Complete);
    }

    #[tokio::test]
    async fn har_export_leaves_out_credentials_that_appeared_after_the_check() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, id) = pending_flow(tmp.path());
        let epoch = store.version().0;
        // The UI's check finds nothing, so nobody is asked...
        assert!(!aemu_proxy::flows_credential_check(&store, &[id], &crate::has_secret).any());
        // ...then the answer comes while the save dialog is open.
        answer_with_cookie(&store, id);
        let dest = tmp.path().join("late.har");
        let (path, left_out) = export_har(
            Arc::clone(&store),
            vec![id],
            HarCredentials::NoneFound,
            epoch,
            dest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(path, dest);
        assert!(left_out, "said in the result");
        let text = std::fs::read_to_string(&dest).unwrap();
        assert!(!text.contains("late-cookie-value"), "{text}");
        assert!(text.contains("example.com/login"), "{text}");

        // Still nothing found: written as is, nothing said.
        let (clean, cid) = store_with_body(tmp.path(), StoreLimits::default(), "", b"plain");
        let clean_epoch = clean.version().0;
        let (_, left_out) = export_har(
            Arc::new(clean),
            vec![cid],
            HarCredentials::NoneFound,
            clean_epoch,
            tmp.path().join("clean.har"),
        )
        .await
        .unwrap();
        assert!(!left_out);
        let text = std::fs::read_to_string(tmp.path().join("clean.har")).unwrap();
        assert!(text.contains("plain"), "{text}");
    }

    #[tokio::test]
    async fn har_export_keeps_credentials_the_user_chose_to_include() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, id) = pending_flow(tmp.path());
        answer_with_cookie(&store, id);
        let epoch = store.version().0;
        let dest = tmp.path().join("with.har");
        let (_, left_out) = export_har(
            Arc::clone(&store),
            vec![id],
            HarCredentials::Include,
            epoch,
            dest.clone(),
        )
        .await
        .unwrap();
        assert!(!left_out);
        let text = std::fs::read_to_string(&dest).unwrap();
        assert!(text.contains("late-cookie-value"), "{text}");
        // "Without credentials" masks them.
        let masked = tmp.path().join("without.har");
        export_har(
            store,
            vec![id],
            HarCredentials::Redact,
            epoch,
            masked.clone(),
        )
        .await
        .unwrap();
        let text = std::fs::read_to_string(&masked).unwrap();
        assert!(!text.contains("late-cookie-value"), "{text}");
    }

    #[tokio::test]
    async fn har_export_refuses_flows_of_another_store_or_a_clear() {
        let tmp = tempfile::tempdir().unwrap();
        // Checked against a loaded session...
        let (session, id) = pending_flow(tmp.path());
        let checked = session.version().0;
        // ...but the live store, with the same ids, is shown when written.
        let (live, live_id) = pending_flow(&tmp.path().join("live"));
        answer_with_cookie(&live, live_id);
        assert_eq!(id, live_id, "ids restart in every store");
        let dest = tmp.path().join("stale.har");
        for credentials in [HarCredentials::NoneFound, HarCredentials::Include] {
            let e = export_har(
                Arc::clone(&live),
                vec![id],
                credentials,
                checked,
                dest.clone(),
            )
            .await
            .unwrap_err();
            assert_eq!(e, TRAFFIC_CHANGED_EXPORT);
            assert!(!dest.exists(), "nothing written");
        }
        // A clear is a change too.
        session.clear();
        let e = export_har(
            session,
            vec![id],
            HarCredentials::Include,
            checked,
            dest.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(e, TRAFFIC_CHANGED_EXPORT);
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn save_session_refuses_a_changed_store() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, _) = pending_flow(tmp.path());
        let checked = store.version().0;
        store.clear();
        let dest = tmp.path().join("s.aemutraffic");
        let e = save_session_file(store, checked, dest.clone(), SaveTraces::None)
            .await
            .unwrap_err();
        assert_eq!(e, TRAFFIC_CHANGED_SAVE);
        assert!(!dest.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn export_har_replaces_a_link_without_following_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, id) = store_with_body(tmp.path(), StoreLimits::default(), "", b"x");
        let target = tmp.path().join("precious.txt");
        std::fs::write(&target, "keep me").unwrap();
        let dest = tmp.path().join("link.har");
        std::os::unix::fs::symlink(&target, &dest).unwrap();
        let epoch = store.version().0;
        export_har(
            Arc::new(store),
            vec![id],
            HarCredentials::Include,
            epoch,
            dest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me");
        assert!(std::fs::symlink_metadata(&dest).unwrap().is_file());
        // A folder that doesn't exist: an error, nothing written.
        let other = tempfile::tempdir().unwrap();
        let (store, id) = store_with_body(other.path(), StoreLimits::default(), "", b"x");
        let bad = tmp.path().join("missing").join("out.har");
        let epoch = store.version().0;
        assert!(
            export_har(
                Arc::new(store),
                vec![id],
                HarCredentials::Include,
                epoch,
                bad
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn load_session_switches_the_shown_store() {
        let tmp = tempfile::tempdir().unwrap();
        let proxy = Proxy::new(&tmp.path().join("tmp"), tmp.path().join("markers"));
        let traces = Arc::new(crate::TraceStore::default());
        let (shown, live_epoch) = lock(&proxy.shown).clone();
        assert!(Arc::ptr_eq(&shown, &proxy.live));
        // A session saved from another store.
        let (store, _) = store_with_body(tmp.path(), StoreLimits::default(), "", b"saved body");
        let path = tmp.path().join("a.aemutraffic");
        let s = Arc::new(store);
        assert_eq!(
            save_session_file(
                Arc::clone(&s),
                s.version().0,
                path.clone(),
                SaveTraces::None
            )
            .await
            .unwrap(),
            (path.clone(), 0)
        );

        let (file, report, _) = load_session_into(&proxy, &traces, path.clone())
            .await
            .unwrap();
        assert_eq!(file, "a.aemutraffic");
        assert_eq!((report.flows, report.skipped), (1, 0));
        let (first, first_epoch) = lock(&proxy.shown).clone();
        assert!(first.read_only());
        assert_ne!(first_epoch, live_epoch);
        let row = first.summaries_since(0, 10).rows.remove(0);
        assert_eq!(
            first
                .body(row.id, Side::Response, aemu_proxy::BodyForm::Raw, 0, 100)
                .unwrap(),
            b"saved body"
        );
        let sessions = |dir: &Path| -> Vec<String> {
            std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("session-"))
                .collect()
        };
        assert_eq!(sessions(&tmp.path().join("tmp")).len(), 1);

        // Another load replaces it; the first one's folder goes.
        let (_, _, _) = load_session_into(&proxy, &traces, path.clone())
            .await
            .unwrap();
        let (second, second_epoch) = lock(&proxy.shown).clone();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(second_epoch != first_epoch && second_epoch != live_epoch);
        assert_eq!(sessions(&tmp.path().join("tmp")).len(), 1);

        // A file that isn't a session leaves the shown store alone.
        let bad = tmp.path().join("bad.aemutraffic");
        std::fs::write(&bad, "not a zip").unwrap();
        let err = load_session_into(&proxy, &traces, bad).await.unwrap_err();
        assert!(err.contains("not a traffic session"), "{err}");
        assert_eq!(lock(&proxy.shown).1, second_epoch);
        assert_eq!(sessions(&tmp.path().join("tmp")).len(), 1);

        // Close: back to the live store, with an epoch never used before.
        close_session(&proxy, &traces).await;
        let (back, back_epoch) = lock(&proxy.shown).clone();
        assert!(Arc::ptr_eq(&back, &proxy.live));
        assert!(![live_epoch, first_epoch, second_epoch].contains(&back_epoch));
        assert!(sessions(&tmp.path().join("tmp")).is_empty());
        // Closing again changes nothing.
        close_session(&proxy, &traces).await;
        assert_eq!(lock(&proxy.shown).1, back_epoch);
    }

    #[tokio::test]
    async fn session_saves_and_opens_the_devices_traces() {
        use aemu_frida::{Preset, RunId, TraceEvent};
        let tmp = tempfile::tempdir().unwrap();
        let proxy = Proxy::new(&tmp.path().join("tmp"), tmp.path().join("markers"));
        let traces = Arc::new(crate::TraceStore::default());
        let started = time::OffsetDateTime::from_unix_timestamp(1_797_494_887).unwrap();
        let name = traces.begin(
            "dev",
            RunId(1),
            "com.example.app",
            &[Preset::Crypto],
            started,
        );
        let event = TraceEvent {
            at_ms: 1_797_494_887_000,
            preset: Preset::Crypto,
            api: "javax.crypto.Cipher.init".into(),
            args: vec!["AES/GCM/NoPadding".into()],
            ret: None,
            thread: Some(3),
        };
        traces.push("dev", RunId(1), std::slice::from_ref(&event));
        traces.begin("other", RunId(2), "com.other", &[Preset::File], started);
        let (store, _) = store_with_body(tmp.path(), StoreLimits::default(), "", b"saved body");
        let s = Arc::new(store);
        let path = tmp.path().join("t.aemutraffic");
        let (_, left_out) = save_session_file(
            Arc::clone(&s),
            s.version().0,
            path.clone(),
            SaveTraces::Device(Arc::clone(&traces), "dev".into()),
        )
        .await
        .unwrap();
        assert_eq!(left_out, 0);

        // Opened on another computer: no device named "dev" is needed.
        let opened = Arc::new(crate::TraceStore::default());
        let (_, report, got) = load_session_into(&proxy, &opened, path).await.unwrap();
        assert_eq!((report.flows, report.skipped), (1, 0));
        // Only the chosen device's trace went into the file.
        assert_eq!(report.attachments.len(), 1);
        assert_eq!(report.attachments[0].name, name);
        assert_eq!((got.traces, got.lines_skipped, got.left_out), (1, 0, 0));
        assert!(opened.traces("dev").is_empty(), "never on a device");
        let m = &opened.loaded_traces()[0];
        assert_eq!(m.from_file.as_deref(), Some("t.aemutraffic"));
        assert_eq!(opened.loaded_trace_page(&m.name, 0, 10), vec![event]);

        // Re-saving the open session carries its own traces, with origin.
        let shown = proxy.shown_store();
        let again = tmp.path().join("again.aemutraffic");
        save_session_file(
            Arc::clone(&shown),
            shown.version().0,
            again.clone(),
            SaveTraces::Session(Arc::clone(&opened)),
        )
        .await
        .unwrap();
        let third = Arc::new(crate::TraceStore::default());
        let (_, _, got) = load_session_into(&proxy, &third, again).await.unwrap();
        assert_eq!(got.traces, 1);
        assert_eq!(
            third.loaded_traces()[0].origin.as_deref(),
            Some("t.aemutraffic")
        );

        // Close session frees them.
        close_session(&proxy, &third).await;
        assert!(third.loaded_traces().is_empty());
        assert!(Arc::ptr_eq(&proxy.shown_store(), &proxy.live));
    }

    #[test]
    fn credentials_detected_with_the_core_secret_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, id) = store_with_body(tmp.path(), StoreLimits::default(), "", b"");
        let d = store.detail(id).unwrap();
        assert!(!aemu_proxy::has_credentials(
            &d,
            b"hello",
            crate::has_secret
        ));
        assert!(aemu_proxy::has_credentials(
            &d,
            b"user=a&password=hunter22", // secret-scan:allow
            crate::has_secret
        ));
        let mut far = vec![b'a'; 20_000];
        far.extend_from_slice(b" AKIAABCDEFGHIJKLMNOP "); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        assert!(aemu_proxy::has_credentials(&d, &far, crate::has_secret));
        // Percent-encoded: masked by Redact, so it counts.
        let mut enc = d.clone();
        enc.summary.path = "/v1/login?api%5Fkey=abcdef123".into();
        assert!(aemu_proxy::has_credentials(&enc, b"", crate::has_secret));
        // A response body the rules flag counts for a HAR.
        let (store, id) = store_with_body(
            tmp.path(),
            StoreLimits::default(),
            "",
            b"{\"password\":\"hunter22\"}", // secret-scan:allow
        );
        assert!(aemu_proxy::flow_has_credentials(
            &store,
            id,
            &crate::has_secret
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn flows_changed_is_coalesced() {
        let version = Arc::new(AtomicU64::new(0));
        let emits = Arc::new(AtomicU64::new(0));
        let wake = Arc::new(Notify::new());
        let (v, e, w) = (version.clone(), emits.clone(), wake.clone());
        let watcher = tokio::spawn(async move {
            watch_changes(
                move || v.load(Ordering::SeqCst),
                || true,
                &w,
                Duration::from_millis(100),
                move || {
                    e.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
        });
        // 1000 changes over one second.
        for _ in 0..1000 {
            version.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        let n = emits.load(Ordering::SeqCst);
        assert!((5..=11).contains(&n), "{n} events for 1000 changes");
        // Quiet: nothing more.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(emits.load(Ordering::SeqCst), n);
        watcher.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_watcher_looks_only_when_woken() {
        let version = Arc::new(AtomicU64::new(0));
        let emits = Arc::new(AtomicU64::new(0));
        let wake = Arc::new(Notify::new());
        let (v, e, w) = (version.clone(), emits.clone(), wake.clone());
        let watcher = tokio::spawn(async move {
            watch_changes(
                move || v.load(Ordering::SeqCst),
                || false,
                &w,
                Duration::from_millis(100),
                move || {
                    e.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
        });
        // The watcher reads its first version.
        tokio::time::sleep(Duration::from_millis(1)).await;
        version.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(emits.load(Ordering::SeqCst), 0);
        wake.notify_one();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(emits.load(Ordering::SeqCst), 1);
        watcher.abort();
    }
}
