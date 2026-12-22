//! The Intercept hub: requests and responses held until the owner forwards,
//! edits or drops them, or their auto-forward deadline passes.
//!
//! Each device has its own queue of at most [`MAX_HELD`] items; past that
//! items pass through without pausing (and are counted). A held item waits
//! on a `oneshot` for its verdict, at most until its deadline, which is
//! always shorter than the relay's idle cut. The hub's lock is never held
//! across an await, and a hold whose future is dropped (the client went
//! away) takes its item out of the queue.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout_at};

use crate::flow::{FlowId, FlowSummary, Header, HoldOutcome, Side};
use crate::raw::{EditError, MAX_EDIT_BODY, parse_request_head, parse_response_head};

/// The shortest auto-forward deadline.
pub const MIN_AUTO_FORWARD: Duration = Duration::from_secs(60);
/// The longest auto-forward deadline (below the relay's 5-minute idle cut,
/// so a held request never outlives its connection's patience).
pub const MAX_AUTO_FORWARD: Duration = Duration::from_secs(240);
/// The auto-forward deadline the app starts with.
pub const DEFAULT_AUTO_FORWARD: Duration = Duration::from_secs(120);
/// Items held per device at most; more pass through without pausing.
pub const MAX_HELD: usize = 64;
/// Body bytes the proxy may buffer for Intercept per device at once (each
/// read reserves `MAX_EDIT_BODY`). Beyond it an item is held head-only,
/// and a condition on the body doesn't match.
pub const MAX_BUFFERED_PER_DEVICE: usize = 64 * 1024 * 1024;

/// A held item, unique over the hub's life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HeldId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeldKind {
    Request,
    Response,
}

/// A held item's body as the owner sees it. Untrusted text, shared (a
/// pull copies no text).
#[derive(Clone, PartialEq, Eq)]
pub enum HeldBody {
    Empty,
    /// Editable text (at most `MAX_EDIT_BODY` bytes).
    Text(Arc<str>),
    /// Editable text of `len` bytes, left out of a light view
    /// ([`InterceptHub::held`]); [`InterceptHub::held_body`] has it. The
    /// hub never holds this.
    TextLen {
        len: u64,
    },
    /// Not text: shown as its length, forwarded unchanged.
    Binary {
        len: u64,
    },
    /// Larger than `MAX_EDIT_BODY`, or it didn't arrive in time: only the
    /// head can be edited; the body is forwarded unchanged.
    TooLarge,
}

impl fmt::Debug for HeldBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeldBody::Empty => f.write_str("Empty"),
            HeldBody::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
            HeldBody::TextLen { len } => write!(f, "TextLen {{ len: {len} }}"),
            HeldBody::Binary { len } => write!(f, "Binary {{ len: {len} }}"),
            HeldBody::TooLarge => f.write_str("TooLarge"),
        }
    }
}

/// One held item, as the UI shows it.
#[derive(Clone)]
pub struct HeldView {
    pub id: HeldId,
    pub kind: HeldKind,
    pub flow: FlowId,
    pub summary: FlowSummary,
    /// The editable head (start line and headers). Untrusted text.
    pub head: Arc<str>,
    pub body: HeldBody,
    pub held_for: Duration,
    /// Time left until it is forwarded unchanged.
    pub forwards_in: Duration,
}

impl fmt::Debug for HeldView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldView")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("flow", &self.flow)
            .field("summary", &self.summary)
            .field("head", &format_args!("<{} bytes>", self.head.len()))
            .field("body", &self.body)
            .field("held_for", &self.held_for)
            .field("forwards_in", &self.forwards_in)
            .finish()
    }
}

/// The owner's decision on a held item.
pub enum Verdict {
    /// Send it on unchanged.
    Forward,
    /// Send the edited head (and body; `None` keeps the original body).
    Edited { head: String, body: Option<String> },
    /// Don't send it on.
    Drop,
}

impl fmt::Debug for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verdict::Forward => f.write_str("Forward"),
            Verdict::Drop => f.write_str("Drop"),
            Verdict::Edited { head, body } => {
                let body = body.as_ref().map(String::len);
                f.debug_struct("Edited")
                    .field("head", &format_args!("<{} bytes>", head.len()))
                    .field(
                        "body",
                        &format_args!("{}", body.map_or("none".into(), |n| format!("<{n} bytes>"))),
                    )
                    .finish()
            }
        }
    }
}

/// Why a verdict wasn't taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecideError {
    /// The item isn't held any more (forwarded, auto-forwarded, released,
    /// or its client went away).
    Gone,
    /// The edit was refused; the item stays held.
    Invalid(EditError),
    /// A new body was given for a body that can't be edited (binary, too
    /// large, or not all arrived); only the head can be. The item stays
    /// held.
    BodyNotEditable,
}

impl fmt::Display for DecideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecideError::Gone => f.write_str("It isn't held any more"),
            DecideError::Invalid(e) => fmt::Display::fmt(e, f),
            DecideError::BodyNotEditable => {
                f.write_str("Only the head can be edited; the body is sent on unchanged")
            }
        }
    }
}

impl std::error::Error for DecideError {}

/// What a pause condition looks at.
pub struct PauseFacts<'a> {
    pub side: Side,
    pub summary: &'a FlowSummary,
    pub headers: &'a [Header],
    /// The collected body, when it was collected whole.
    pub body: Option<&'a [u8]>,
}

/// A condition that decides whether an item is held.
pub type PauseWhen = Arc<dyn Fn(&PauseFacts<'_>) -> bool + Send + Sync>;

/// A device's interception settings.
#[derive(Clone)]
pub struct InterceptConfig {
    pub requests: bool,
    pub responses: bool,
    /// True for a path (static assets) that is never held.
    pub skip_static: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    /// Clamped to [`MIN_AUTO_FORWARD`]..=[`MAX_AUTO_FORWARD`] when an item
    /// is held.
    pub auto_forward: Duration,
    pub when: Option<PauseWhen>,
    /// The part of `when` the head decides (the summary and the headers,
    /// the body counting as not read). It runs first: an item it refuses
    /// passes on without its body being read.
    pub head_when: Option<PauseWhen>,
    /// Whether `when` looks at the body of (request, response) messages
    /// (`body:`, `req:`, `res:`; not `header:`). Only then is a body read
    /// before `when` runs; otherwise `when` is decided on the head and a
    /// body is read only for an item that will be held.
    pub uses_body: (bool, bool),
    /// The condition needs the connection's app, so wait for it.
    pub waits_for_package: bool,
}

impl InterceptConfig {
    /// Whether `when` needs the body of a `side` message read first.
    pub fn needs_body(&self, side: Side) -> bool {
        self.when.is_some()
            && match side {
                Side::Request => self.uses_body.0,
                Side::Response => self.uses_body.1,
            }
    }
}

impl fmt::Debug for InterceptConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterceptConfig")
            .field("requests", &self.requests)
            .field("responses", &self.responses)
            .field("auto_forward", &self.auto_forward)
            .field("when", &self.when.is_some())
            .field("uses_body", &self.uses_body)
            .field("waits_for_package", &self.waits_for_package)
            .finish_non_exhaustive()
    }
}

/// An item the proxy path asks the hub to hold.
pub(crate) struct Pending {
    pub kind: HeldKind,
    pub flow: FlowId,
    pub summary: FlowSummary,
    pub head: Arc<str>,
    pub body: HeldBody,
}

type Reply = (Verdict, HoldOutcome);

struct Entry {
    id: HeldId,
    item: Pending,
    since: Instant,
    deadline: Instant,
    tx: oneshot::Sender<Reply>,
}

#[derive(Default)]
struct DeviceQueue {
    cfg: Option<InterceptConfig>,
    /// In arrival order.
    items: Vec<Entry>,
    passed: u64,
}

impl Entry {
    /// The item as the UI sees it; `full` with its body text.
    fn view(&self, now: Instant, full: bool) -> HeldView {
        let body = match &self.item.body {
            HeldBody::Text(t) if !full => HeldBody::TextLen {
                len: u64::try_from(t.len()).unwrap_or(u64::MAX),
            },
            other => other.clone(),
        };
        HeldView {
            id: self.id,
            kind: self.item.kind,
            flow: self.item.flow,
            summary: self.item.summary.clone(),
            head: Arc::clone(&self.item.head),
            body,
            held_for: now.saturating_duration_since(self.since),
            forwards_in: self.deadline.saturating_duration_since(now),
        }
    }
}

impl DeviceQueue {
    fn take(&mut self, id: HeldId) -> Option<Entry> {
        let i = self.items.iter().position(|e| e.id == id)?;
        Some(self.items.remove(i))
    }
}

/// The held items of every device. Shared by the proxy path (which holds)
/// and the app (which decides).
pub struct InterceptHub {
    devices: Mutex<HashMap<String, DeviceQueue>>,
    next_id: AtomicU64,
    version: watch::Sender<u64>,
    /// The shortest deadline in milliseconds: [`MIN_AUTO_FORWARD`] except
    /// in tests.
    floor_ms: AtomicU64,
    /// Body bytes buffered per device, and the most allowed
    /// ([`MAX_BUFFERED_PER_DEVICE`] except in tests).
    buffered: Mutex<HashMap<String, Arc<AtomicUsize>>>,
    buffer_budget: AtomicUsize,
    /// Runs inside `decide` just before the verdict is sent (tests only).
    #[cfg(test)]
    race_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl Default for InterceptHub {
    fn default() -> Self {
        InterceptHub::new()
    }
}

impl fmt::Debug for InterceptHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterceptHub")
            .field("version", &self.version())
            .finish_non_exhaustive()
    }
}

impl InterceptHub {
    pub fn new() -> InterceptHub {
        InterceptHub {
            devices: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            version: watch::Sender::new(0),
            floor_ms: AtomicU64::new(millis(MIN_AUTO_FORWARD)),
            buffered: Mutex::new(HashMap::new()),
            buffer_budget: AtomicUsize::new(MAX_BUFFERED_PER_DEVICE),
            #[cfg(test)]
            race_hook: Mutex::new(None),
        }
    }

    /// Lowers the shortest deadline (tests only; capped at the longest).
    #[cfg(any(test, feature = "test-knobs"))]
    pub(crate) fn set_auto_forward_floor(&self, floor: Duration) {
        self.floor_ms.store(millis(floor), Ordering::Relaxed);
    }

    /// Changes the per-device buffer budget (tests only).
    #[cfg(any(test, feature = "test-knobs"))]
    pub(crate) fn set_buffer_budget(&self, bytes: usize) {
        self.buffer_budget.store(bytes, Ordering::Relaxed);
    }

    /// Reserves room to buffer one body of at most `MAX_EDIT_BODY` for
    /// `device`; `None` when its budget is used up. The room is given back
    /// when the permit is dropped (the proxy path drops it only once the
    /// buffered body has been sent on or dropped).
    pub(crate) fn reserve_buffer(&self, device: &str) -> Option<BufferPermit> {
        let used = Arc::clone(
            self.buffered
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(device.to_string())
                .or_default(),
        );
        let budget = self.buffer_budget.load(Ordering::Relaxed);
        used.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            n.checked_add(MAX_EDIT_BODY).filter(|&m| m <= budget)
        })
        .ok()?;
        Some(BufferPermit { used })
    }

    /// Whether an item of `device` could be held now (interception on and
    /// room in the queue), checked before anything is read. A full queue
    /// counts the item in [`passed_unpaused`](Self::passed_unpaused).
    pub(crate) fn can_hold(&self, device: &str) -> bool {
        let full = {
            let mut devices = self.lock();
            let Some(q) = devices.get_mut(device).filter(|q| q.cfg.is_some()) else {
                return false;
            };
            if q.items.len() < MAX_HELD {
                return true;
            }
            q.passed = q.passed.saturating_add(1);
            true
        };
        if full {
            self.bump();
        }
        false
    }

    #[cfg(test)]
    fn set_race_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self
            .race_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn race_hook(&self) {
        if let Some(hook) = &*self
            .race_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            hook();
        }
    }

    fn clamp_auto_forward(&self, d: Duration) -> Duration {
        let floor = Duration::from_millis(self.floor_ms.load(Ordering::Relaxed));
        d.clamp(floor.min(MAX_AUTO_FORWARD), MAX_AUTO_FORWARD)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, DeviceQueue>> {
        self.devices.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Never called with the devices lock held (a watcher's callback may
    /// read the hub).
    fn bump(&self) {
        self.version.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Sets (or with `None` turns off) interception for `device`. Turning
    /// it off releases the device's held items unchanged (`Released`).
    pub fn set_config(&self, device: &str, cfg: Option<InterceptConfig>) {
        {
            let mut devices = self.lock();
            match cfg {
                Some(cfg) => devices.entry(device.to_string()).or_default().cfg = Some(cfg),
                None => {
                    if let Some(q) = devices.remove(device) {
                        send_all(q.items, HoldOutcome::Released);
                    }
                }
            }
        }
        self.bump();
    }

    /// The device's settings, when interception is on for it.
    pub(crate) fn config(&self, device: &str) -> Option<InterceptConfig> {
        self.lock().get(device).and_then(|q| q.cfg.clone())
    }

    /// The device's held items, oldest first, as light views: a text body
    /// is only its length (`HeldBody::TextLen`; [`held_body`](Self::held_body)
    /// has the text). Under the lock only shared text is referenced, never
    /// copied.
    pub fn held(&self, device: &str) -> Vec<HeldView> {
        let now = Instant::now();
        let devices = self.lock();
        let Some(q) = devices.get(device) else {
            return Vec::new();
        };
        q.items.iter().map(|e| e.view(now, false)).collect()
    }

    /// Held item `id` of the device with its body text (for the editor);
    /// `None` when it isn't held any more.
    pub fn held_body(&self, device: &str, id: HeldId) -> Option<HeldView> {
        let now = Instant::now();
        let devices = self.lock();
        let q = devices.get(device)?;
        q.items
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.view(now, true))
    }

    /// How many items the device holds.
    pub fn held_count(&self, device: &str) -> usize {
        self.lock().get(device).map_or(0, |q| q.items.len())
    }

    /// Takes the owner's verdict on a held item. An edit is checked first
    /// (the head parsed as a request or response, the body at most
    /// `MAX_EDIT_BODY`, and a new body only where the held body is empty or
    /// text); a refused edit leaves the item held. `Ok` means the hold got
    /// this verdict: the item leaves the queue and the verdict is sent in
    /// one step under the lock, so it can't race the deadline.
    pub fn decide(&self, device: &str, id: HeldId, v: Verdict) -> Result<(), DecideError> {
        let (kind, body_editable) = {
            let devices = self.lock();
            devices
                .get(device)
                .and_then(|q| q.items.iter().find(|e| e.id == id))
                .map(|e| {
                    let editable = matches!(e.item.body, HeldBody::Empty | HeldBody::Text(_));
                    (e.item.kind, editable)
                })
                .ok_or(DecideError::Gone)?
        };
        // Parsed outside the lock; the item may go meanwhile (then `Gone`).
        let outcome = match &v {
            Verdict::Forward => HoldOutcome::Forwarded,
            Verdict::Drop => HoldOutcome::Dropped,
            Verdict::Edited { head, body } => {
                if body.is_some() && !body_editable {
                    return Err(DecideError::BodyNotEditable);
                }
                if body.as_ref().is_some_and(|b| b.len() > MAX_EDIT_BODY) {
                    return Err(DecideError::Invalid(EditError::BodyTooLarge));
                }
                match kind {
                    HeldKind::Request => parse_request_head(head).map(drop),
                    HeldKind::Response => parse_response_head(head).map(drop),
                }
                .map_err(DecideError::Invalid)?;
                HoldOutcome::Edited
            }
        };
        let sent = {
            let mut devices = self.lock();
            let entry = devices
                .get_mut(device)
                .and_then(|q| q.take(id))
                .ok_or(DecideError::Gone)?;
            #[cfg(test)]
            self.race_hook();
            // Sent before the lock goes: once the item is out of the queue
            // its reply is already in the channel (see `hold`).
            entry.tx.send((v, outcome)).is_ok()
        };
        self.bump();
        if sent { Ok(()) } else { Err(DecideError::Gone) }
    }

    /// Forwards every held item of `device` unchanged, oldest first.
    pub fn forward_all(&self, device: &str) {
        let any = {
            let mut devices = self.lock();
            let items = devices
                .get_mut(device)
                .map(|q| std::mem::take(&mut q.items))
                .unwrap_or_default();
            let any = !items.is_empty();
            send_all(items, HoldOutcome::Forwarded);
            any
        };
        if any {
            self.bump();
        }
    }

    /// Releases every held item of `device` unchanged (`Released`), oldest
    /// first, and keeps its settings: Intercept stays on (its listener is
    /// about to restart, say).
    pub fn release(&self, device: &str) {
        let any = {
            let mut devices = self.lock();
            let items = devices
                .get_mut(device)
                .map(|q| std::mem::take(&mut q.items))
                .unwrap_or_default();
            let any = !items.is_empty();
            send_all(items, HoldOutcome::Released);
            any
        };
        if any {
            self.bump();
        }
    }

    /// Releases every held item of every device unchanged (`Released`).
    /// The devices' settings stay.
    pub fn release_everything(&self) {
        let any = {
            let mut devices = self.lock();
            let items: Vec<Entry> = devices
                .values_mut()
                .flat_map(|q| std::mem::take(&mut q.items))
                .collect();
            let any = !items.is_empty();
            send_all(items, HoldOutcome::Released);
            any
        };
        if any {
            self.bump();
        }
    }

    /// Goes up on every change to the held items or the settings.
    pub fn version(&self) -> u64 {
        *self.version.borrow()
    }

    /// Items that passed without pausing because the device's queue was
    /// full (since interception was turned on).
    pub fn passed_unpaused(&self, device: &str) -> u64 {
        self.lock().get(device).map_or(0, |q| q.passed)
    }

    /// A receiver woken on every version change.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.version.subscribe()
    }

    /// [`try_hold`](Self::try_hold), with an item that wasn't paused
    /// counted as `Forward` and `Released`.
    #[cfg(test)]
    pub(crate) async fn hold(&self, device: &str, item: Pending) -> Reply {
        self.try_hold(device, item, &AtomicBool::new(false))
            .await
            .unwrap_or((Verdict::Forward, HoldOutcome::Released))
    }

    /// Holds `item` until a verdict, the device's auto-forward deadline, or
    /// interception being turned off. `None` at once when it isn't paused:
    /// interception is off for the device, or its queue is full (counted in
    /// [`passed_unpaused`](Self::passed_unpaused)); the item then has no
    /// hold outcome. Dropping the future takes the item out of the queue.
    ///
    /// `draining` is the listener's flag: set, the listener is about to stop
    /// and nothing is held (the item passes at once, uncounted). It is read
    /// under the hub's lock, so an item is either refused here or queued
    /// before a [`release`](Self::release) that follows the flag.
    pub(crate) async fn try_hold(
        &self,
        device: &str,
        item: Pending,
        draining: &AtomicBool,
    ) -> Option<Reply> {
        let (tx, mut rx) = oneshot::channel();
        let id = HeldId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let deadline = {
            let mut devices = self.lock();
            if draining.load(Ordering::SeqCst) {
                return None;
            }
            let q = devices.get_mut(device)?;
            let cfg = q.cfg.as_ref()?;
            if q.items.len() >= MAX_HELD {
                q.passed = q.passed.saturating_add(1);
                drop(devices);
                self.bump();
                return None;
            }
            let since = Instant::now();
            let deadline = since + self.clamp_auto_forward(cfg.auto_forward);
            q.items.push(Entry {
                id,
                item,
                since,
                deadline,
                tx,
            });
            deadline
        };
        self.bump();
        // From here on, however this future ends, the item leaves the queue.
        let guard = Unqueue {
            hub: self,
            device,
            id,
        };
        Some(match timeout_at(deadline, &mut rx).await {
            Ok(Ok(reply)) => reply,
            // The sender went without a verdict: only if the hub dropped
            // the entry, which it doesn't; send it on.
            Ok(Err(_)) => (Verdict::Forward, HoldOutcome::Released),
            Err(_) => {
                // Whoever takes the item out of the queue owns it. Every
                // other taker sends its reply under the same lock, so if
                // the item is gone the reply is already in `rx`.
                if guard.unqueue() {
                    (Verdict::Forward, HoldOutcome::AutoForwarded)
                } else {
                    rx.try_recv()
                        .unwrap_or((Verdict::Forward, HoldOutcome::Released))
                }
            }
        })
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Called with the devices lock held (a send never blocks).
fn send_all(items: Vec<Entry>, outcome: HoldOutcome) {
    for e in items {
        // A hold that already went away has nothing to receive it.
        let _ = e.tx.send((Verdict::Forward, outcome));
    }
}

/// Room reserved in a device's buffer budget (`MAX_EDIT_BODY`), given back
/// on drop.
pub(crate) struct BufferPermit {
    used: Arc<AtomicUsize>,
}

impl Drop for BufferPermit {
    fn drop(&mut self) {
        self.used.fetch_sub(MAX_EDIT_BODY, Ordering::AcqRel);
    }
}

/// Takes a hold's item out of the queue when the hold ends or is dropped.
struct Unqueue<'a> {
    hub: &'a InterceptHub,
    device: &'a str,
    id: HeldId,
}

impl Unqueue<'_> {
    /// Removes the item if it is still queued; true if it was.
    fn unqueue(&self) -> bool {
        let removed = self
            .hub
            .lock()
            .get_mut(self.device)
            .and_then(|q| q.take(self.id))
            .is_some();
        if removed {
            self.hub.bump();
        }
        removed
    }
}

impl Drop for Unqueue<'_> {
    fn drop(&mut self) {
        self.unqueue();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use time::OffsetDateTime;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::flow::{EditMark, FlowId, FlowState, FlowSummary, Origin, Protocol, Transport};
    use crate::raw::EditError;

    fn summary(n: u64, device: &str) -> FlowSummary {
        FlowSummary {
            id: FlowId(n),
            seq: 1,
            conn: 1,
            started: OffsetDateTime::UNIX_EPOCH,
            device: device.into(),
            package: None,
            method: "GET".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            path: "/".into(),
            status: None,
            content_type: None,
            req_size: 0,
            res_size: 0,
            duration_ms: None,
            state: FlowState::Pending,
            transport: Transport::Tcp,
            protocol: Some(Protocol::Http1),
            origin: Origin::Device,
            req_edit: EditMark::default(),
            res_edit: EditMark::default(),
            app_source: crate::flow::AppSource::Inferred,
            ws_messages: 0,
        }
    }

    fn pending(n: u64, device: &str) -> Pending {
        Pending {
            kind: HeldKind::Request,
            flow: FlowId(n),
            summary: summary(n, device),
            head: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
            body: HeldBody::Empty,
        }
    }

    fn config(auto_forward: Duration) -> InterceptConfig {
        InterceptConfig {
            requests: true,
            responses: false,
            skip_static: Arc::new(|_| false),
            auto_forward,
            when: None,
            uses_body: (false, false),
            head_when: None,
            waits_for_package: false,
        }
    }

    fn hub_on(devices: &[&str]) -> Arc<InterceptHub> {
        let hub = Arc::new(InterceptHub::new());
        for d in devices {
            hub.set_config(d, Some(config(DEFAULT_AUTO_FORWARD)));
        }
        hub
    }

    fn spawn_hold(
        hub: &Arc<InterceptHub>,
        device: &str,
        n: u64,
    ) -> JoinHandle<(Verdict, HoldOutcome)> {
        let hub = Arc::clone(hub);
        let device = device.to_string();
        tokio::spawn(async move { hub.hold(&device, pending(n, &device)).await })
    }

    /// Yields until `device` has `n` items held.
    async fn until_held(hub: &InterceptHub, device: &str, n: usize) {
        for _ in 0..10_000 {
            if hub.held(device).len() == n {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("{device} never had {n} held");
    }

    fn is_forward(v: &Verdict) -> bool {
        matches!(v, Verdict::Forward)
    }

    #[tokio::test]
    async fn hold_waits_for_a_verdict() {
        let hub = hub_on(&["d"]);
        let task = spawn_hold(&hub, "d", 1);
        until_held(&hub, "d", 1).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(!task.is_finished());
        let view = &hub.held("d")[0];
        assert_eq!(view.kind, HeldKind::Request);
        assert_eq!(view.flow, FlowId(1));
        assert_eq!(view.summary.id, FlowId(1));
        assert!(view.head.starts_with("GET / HTTP/1.1"));
        assert_eq!(view.body, HeldBody::Empty);

        assert!(hub.config("d").is_some_and(|c| c.requests));
        assert!(hub.config("other").is_none());
        hub.decide("d", view.id, Verdict::Forward).unwrap();
        let (v, outcome) = task.await.unwrap();
        assert!(is_forward(&v));
        assert_eq!(outcome, HoldOutcome::Forwarded);
        assert!(hub.held("d").is_empty());
    }

    #[tokio::test]
    async fn a_light_pull_shares_text_and_leaves_the_body_out() {
        let hub = hub_on(&["d"]);
        let h = Arc::clone(&hub);
        let mut item = pending(1, "d");
        item.body = HeldBody::Text("password=x".into());
        let task = tokio::spawn(async move { h.hold("d", item).await });
        until_held(&hub, "d", 1).await;
        assert_eq!(hub.held_count("d"), 1);
        assert_eq!(hub.held_count("other"), 0);
        let light = hub.held("d").remove(0);
        assert_eq!(light.body, HeldBody::TextLen { len: 10 });
        let full = hub.held_body("d", light.id).expect("held");
        assert_eq!(full.body, HeldBody::Text("password=x".into()));
        // The same text, not a copy.
        assert!(Arc::ptr_eq(&light.head, &full.head));
        let again = hub.held_body("d", light.id).expect("held");
        match (&full.body, &again.body) {
            (HeldBody::Text(a), HeldBody::Text(b)) => assert!(Arc::ptr_eq(a, b)),
            other => panic!("{other:?}"),
        }
        assert!(hub.held_body("d", HeldId(999)).is_none());
        assert!(hub.held_body("other", light.id).is_none());
        hub.decide("d", light.id, Verdict::Forward).unwrap();
        task.await.unwrap();
        assert!(hub.held_body("d", light.id).is_none());
        assert_eq!(hub.held_count("d"), 0);
    }

    #[tokio::test]
    async fn edit_and_drop_verdicts_reach_the_hold() {
        let hub = hub_on(&["d"]);
        let a = spawn_hold(&hub, "d", 1);
        until_held(&hub, "d", 1).await;
        let b = spawn_hold(&hub, "d", 2);
        until_held(&hub, "d", 2).await;
        let held = hub.held("d");
        let edited = Verdict::Edited {
            head: "POST /x HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
            body: Some("hi".into()),
        };
        hub.decide("d", held[0].id, edited).unwrap();
        hub.decide("d", held[1].id, Verdict::Drop).unwrap();
        let (v, outcome) = a.await.unwrap();
        assert!(matches!(v, Verdict::Edited { ref head, body: Some(ref b) }
            if head.starts_with("POST /x") && b == "hi"));
        assert_eq!(outcome, HoldOutcome::Edited);
        let (v, outcome) = b.await.unwrap();
        assert!(matches!(v, Verdict::Drop));
        assert_eq!(outcome, HoldOutcome::Dropped);
    }

    #[tokio::test]
    async fn forward_all_releases_in_order() {
        let hub = hub_on(&["d"]);
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for n in 1..=3u64 {
            let hub2 = Arc::clone(&hub);
            let order = Arc::clone(&order);
            tasks.push(tokio::spawn(async move {
                let r = hub2.hold("d", pending(n, "d")).await;
                order.lock().unwrap().push(n);
                r
            }));
            until_held(&hub, "d", n as usize).await;
        }
        let flows: Vec<FlowId> = hub.held("d").iter().map(|v| v.flow).collect();
        assert_eq!(flows, vec![FlowId(1), FlowId(2), FlowId(3)]);
        let ids: Vec<u64> = hub.held("d").iter().map(|v| v.id.0).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));

        hub.forward_all("d");
        for t in tasks {
            let (v, outcome) = t.await.unwrap();
            assert!(is_forward(&v));
            assert_eq!(outcome, HoldOutcome::Forwarded);
        }
        assert_eq!(*order.lock().unwrap(), vec![1, 2, 3]);
        assert!(hub.held("d").is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn auto_forward_at_the_deadline() {
        let hub = Arc::new(InterceptHub::new());
        hub.set_config("d", Some(config(Duration::from_secs(60))));
        let task = spawn_hold(&hub, "d", 1);
        until_held(&hub, "d", 1).await;

        tokio::time::advance(Duration::from_secs(59)).await;
        let view = &hub.held("d")[0];
        assert_eq!(view.held_for, Duration::from_secs(59));
        assert_eq!(view.forwards_in, Duration::from_secs(1));
        assert!(!task.is_finished());

        tokio::time::advance(Duration::from_secs(1)).await;
        let (v, outcome) = task.await.unwrap();
        assert!(is_forward(&v));
        assert_eq!(outcome, HoldOutcome::AutoForwarded);
        assert!(hub.held("d").is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn auto_forward_is_clamped_to_1_to_4_minutes() {
        assert_eq!(MIN_AUTO_FORWARD, Duration::from_secs(60));
        assert_eq!(MAX_AUTO_FORWARD, Duration::from_secs(240));
        assert_eq!(DEFAULT_AUTO_FORWARD, Duration::from_secs(120));

        let hub = Arc::new(InterceptHub::new());
        hub.set_config("short", Some(config(Duration::from_secs(1))));
        hub.set_config("long", Some(config(Duration::from_secs(3600))));
        let _a = spawn_hold(&hub, "short", 1);
        let _b = spawn_hold(&hub, "long", 2);
        until_held(&hub, "short", 1).await;
        until_held(&hub, "long", 1).await;
        assert_eq!(hub.held("short")[0].forwards_in, MIN_AUTO_FORWARD);
        assert_eq!(hub.held("short")[0].held_for, Duration::ZERO);
        assert_eq!(hub.held("long")[0].forwards_in, MAX_AUTO_FORWARD);
    }

    #[test]
    fn max_auto_forward_is_below_the_relay_idle_cut() {
        const { assert!(MAX_AUTO_FORWARD.as_secs() < crate::engine::IDLE_TIMEOUT.as_secs()) };
    }

    #[tokio::test]
    async fn queue_full_passes_without_pausing_and_counts() {
        assert_eq!(MAX_HELD, 64);
        let hub = hub_on(&["d", "other"]);
        let mut tasks = Vec::new();
        for n in 0..MAX_HELD as u64 {
            tasks.push(spawn_hold(&hub, "d", n));
        }
        until_held(&hub, "d", MAX_HELD).await;
        assert_eq!(hub.passed_unpaused("d"), 0);

        let r = tokio::time::timeout(Duration::from_secs(5), hub.hold("d", pending(99, "d")))
            .await
            .expect("the 65th item passes at once");
        assert!(is_forward(&r.0));
        assert_eq!(hub.passed_unpaused("d"), 1);
        assert_eq!(hub.held("d").len(), MAX_HELD);
        // Another device's queue is its own.
        let _c = spawn_hold(&hub, "other", 100);
        until_held(&hub, "other", 1).await;
        assert_eq!(hub.passed_unpaused("other"), 0);

        hub.forward_all("d");
        for t in tasks {
            assert!(is_forward(&t.await.unwrap().0));
        }
    }

    #[test]
    fn buffer_budget_is_per_device_and_given_back() {
        assert_eq!(MAX_BUFFERED_PER_DEVICE, 64 * 1024 * 1024);
        let hub = InterceptHub::new();
        let permits: Vec<BufferPermit> = (0..MAX_BUFFERED_PER_DEVICE / MAX_EDIT_BODY)
            .map(|_| hub.reserve_buffer("a").expect("room"))
            .collect();
        assert!(hub.reserve_buffer("a").is_none(), "used up");
        assert!(hub.reserve_buffer("b").is_some(), "another device's own");
        drop(permits);
        assert!(hub.reserve_buffer("a").is_some(), "given back");
    }

    #[tokio::test]
    async fn can_hold_counts_a_full_queue_as_passed() {
        let hub = hub_on(&[]);
        assert!(!hub.can_hold("d"), "off");
        hub.set_config("d", Some(config(DEFAULT_AUTO_FORWARD)));
        assert!(hub.can_hold("d"));
        let tasks: Vec<_> = (0..MAX_HELD as u64)
            .map(|n| spawn_hold(&hub, "d", n))
            .collect();
        until_held(&hub, "d", MAX_HELD).await;
        assert!(!hub.can_hold("d"));
        assert_eq!(hub.passed_unpaused("d"), 1);
        hub.forward_all("d");
        for t in tasks {
            t.await.unwrap();
        }
    }

    #[tokio::test]
    async fn try_hold_says_when_it_did_not_pause() {
        let hub = Arc::new(InterceptHub::new());
        assert!(
            hub.try_hold("d", pending(1, "d"), &AtomicBool::new(false))
                .await
                .is_none(),
            "off"
        );
        hub.set_config("d", Some(config(DEFAULT_AUTO_FORWARD)));
        let mut tasks = Vec::new();
        for n in 0..MAX_HELD as u64 {
            tasks.push(spawn_hold(&hub, "d", n));
        }
        until_held(&hub, "d", MAX_HELD).await;
        assert!(
            hub.try_hold("d", pending(99, "d"), &AtomicBool::new(false))
                .await
                .is_none(),
            "full"
        );
        hub.forward_all("d");
        for t in tasks {
            assert_eq!(t.await.unwrap().1, HoldOutcome::Forwarded);
        }
        // Released when interception goes off while held: that is an outcome.
        let h = Arc::clone(&hub);
        let task = tokio::spawn(async move {
            h.try_hold("d", pending(1, "d"), &AtomicBool::new(false))
                .await
        });
        until_held(&hub, "d", 1).await;
        hub.set_config("d", None);
        let (v, outcome) = task.await.unwrap().expect("it was paused");
        assert!(is_forward(&v));
        assert_eq!(outcome, HoldOutcome::Released);
    }

    #[tokio::test]
    async fn hold_without_interception_passes_at_once() {
        let hub = Arc::new(InterceptHub::new());
        let r = tokio::time::timeout(Duration::from_secs(5), hub.hold("d", pending(1, "d")))
            .await
            .expect("not held");
        assert!(is_forward(&r.0));
        assert!(hub.held("d").is_empty());
    }

    #[tokio::test]
    async fn config_off_releases_everything_held_for_that_device_only() {
        let hub = hub_on(&["a", "b"]);
        let a1 = spawn_hold(&hub, "a", 1);
        let a2 = spawn_hold(&hub, "a", 2);
        let b1 = spawn_hold(&hub, "b", 3);
        until_held(&hub, "a", 2).await;
        until_held(&hub, "b", 1).await;

        hub.set_config("a", None);
        for t in [a1, a2] {
            let (v, outcome) = t.await.unwrap();
            assert!(is_forward(&v));
            assert_eq!(outcome, HoldOutcome::Released);
        }
        assert!(hub.held("a").is_empty());
        assert_eq!(hub.held("b").len(), 1);
        assert!(!b1.is_finished());
        // Off means new items aren't held.
        let r = tokio::time::timeout(Duration::from_secs(5), hub.hold("a", pending(4, "a")))
            .await
            .expect("not held");
        assert!(is_forward(&r.0));
        hub.forward_all("b");
        b1.await.unwrap();
    }

    #[tokio::test]
    async fn a_draining_listener_never_holds() {
        let hub = hub_on(&["d"]);
        let draining = AtomicBool::new(true);
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            hub.try_hold("d", pending(1, "d"), &draining),
        )
        .await
        .expect("passed at once");
        assert!(r.is_none());
        assert!(hub.held("d").is_empty());
        assert_eq!(hub.passed_unpaused("d"), 0);
        assert!(hub.config("d").is_some(), "still on");
    }

    #[tokio::test]
    async fn release_sends_one_devices_items_on_and_keeps_it_on() {
        let hub = hub_on(&["a", "b"]);
        let a = spawn_hold(&hub, "a", 1);
        let b = spawn_hold(&hub, "b", 2);
        until_held(&hub, "a", 1).await;
        until_held(&hub, "b", 1).await;
        let before = hub.version();
        hub.release("a");
        let (v, outcome) = a.await.unwrap();
        assert!(is_forward(&v));
        assert_eq!(outcome, HoldOutcome::Released);
        assert!(hub.held("a").is_empty());
        assert!(hub.version() > before);
        // The other device's item stays, and "a" still pauses.
        assert_eq!(hub.held("b").len(), 1);
        assert!(hub.config("a").is_some());
        let again = spawn_hold(&hub, "a", 3);
        until_held(&hub, "a", 1).await;
        hub.forward_all("a");
        hub.forward_all("b");
        again.await.unwrap();
        b.await.unwrap();
        // Nothing held: no change.
        let v = hub.version();
        hub.release("a");
        hub.release("nobody");
        assert_eq!(hub.version(), v);
    }

    #[tokio::test]
    async fn release_everything_releases_all_devices() {
        let hub = hub_on(&["a", "b"]);
        let a = spawn_hold(&hub, "a", 1);
        let b = spawn_hold(&hub, "b", 2);
        until_held(&hub, "a", 1).await;
        until_held(&hub, "b", 1).await;
        hub.release_everything();
        for t in [a, b] {
            let (v, outcome) = t.await.unwrap();
            assert!(is_forward(&v));
            assert_eq!(outcome, HoldOutcome::Released);
        }
        assert!(hub.held("a").is_empty());
        assert!(hub.held("b").is_empty());
    }

    #[tokio::test]
    async fn dropped_hold_future_leaves_the_queue() {
        let hub = hub_on(&["d"]);
        let task = spawn_hold(&hub, "d", 1);
        until_held(&hub, "d", 1).await;
        let id = hub.held("d")[0].id;
        let before = hub.version();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(hub.held("d").is_empty());
        assert!(hub.version() > before);
        assert!(matches!(
            hub.decide("d", id, Verdict::Forward),
            Err(DecideError::Gone)
        ));

        // A future dropped before it is ever polled leaves nothing either.
        drop(hub.hold("d", pending(2, "d")));
        assert!(hub.held("d").is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn decide_on_a_gone_item_says_gone() {
        let hub = hub_on(&["d"]);
        assert!(matches!(
            hub.decide("d", HeldId(999), Verdict::Forward),
            Err(DecideError::Gone)
        ));
        let task = spawn_hold(&hub, "d", 1);
        until_held(&hub, "d", 1).await;
        let id = hub.held("d")[0].id;
        // Another device can't decide it.
        assert!(matches!(
            hub.decide("other", id, Verdict::Forward),
            Err(DecideError::Gone)
        ));
        tokio::time::advance(DEFAULT_AUTO_FORWARD).await;
        assert_eq!(task.await.unwrap().1, HoldOutcome::AutoForwarded);
        assert!(matches!(
            hub.decide("d", id, Verdict::Drop),
            Err(DecideError::Gone)
        ));

        let task = spawn_hold(&hub, "d", 2);
        until_held(&hub, "d", 1).await;
        let id = hub.held("d")[0].id;
        hub.forward_all("d");
        task.await.unwrap();
        assert!(matches!(
            hub.decide("d", id, Verdict::Forward),
            Err(DecideError::Gone)
        ));
    }

    /// `decide` takes the item well before the deadline, then is held up
    /// (by the hook) until past it. Whoever takes the item out of the queue
    /// owns it: the hold must get the owner's verdict, never auto-forward
    /// while `decide` says the verdict was taken.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verdict_racing_the_deadline_is_applied_exactly_once() {
        // The deadline leaves `decide` ample time to take the item under a
        // loaded parallel run (100 ms didn't: the hold auto-forwarded
        // first and `decide` said Gone); the hook then waits past it.
        let deadline = Duration::from_secs(1);
        let hub = Arc::new(InterceptHub::new());
        hub.set_auto_forward_floor(deadline);
        hub.set_config("d", Some(config(deadline)));
        let task = spawn_hold(&hub, "d", 1);
        until_held(&hub, "d", 1).await;
        let id = hub.held("d")[0].id;

        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let done_rx = Mutex::new(done_rx);
        // Waits until the hold has returned, or 1.5 s (well past the
        // deadline) if the hold can't return before the verdict is sent.
        hub.set_race_hook(move || {
            let _ = done_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_millis(1500));
        });
        let waiter = tokio::spawn(async move {
            let r = task.await.unwrap();
            let _ = done_tx.send(());
            r
        });
        let h = Arc::clone(&hub);
        let decided = tokio::task::spawn_blocking(move || h.decide("d", id, Verdict::Drop))
            .await
            .unwrap();
        let (v, outcome) = waiter.await.unwrap();
        assert_eq!(decided, Ok(()));
        assert!(matches!(v, Verdict::Drop));
        assert_eq!(outcome, HoldOutcome::Dropped);
        assert!(hub.held("d").is_empty());
    }

    #[tokio::test]
    async fn body_edit_is_refused_when_the_body_is_not_editable() {
        let hub = hub_on(&["d"]);
        for body in [HeldBody::Binary { len: 10 }, HeldBody::TooLarge] {
            let h = Arc::clone(&hub);
            let mut item = pending(1, "d");
            item.body = body;
            let task = tokio::spawn(async move { h.hold("d", item).await });
            until_held(&hub, "d", 1).await;
            let id = hub.held("d")[0].id;
            let with_body = Verdict::Edited {
                head: "POST / HTTP/1.1\r\n\r\n".into(),
                body: Some("x".into()),
            };
            assert_eq!(
                hub.decide("d", id, with_body),
                Err(DecideError::BodyNotEditable)
            );
            assert_eq!(hub.held("d").len(), 1);
            // The head alone can still be edited.
            let head_only = Verdict::Edited {
                head: "POST / HTTP/1.1\r\n\r\n".into(),
                body: None,
            };
            hub.decide("d", id, head_only).unwrap();
            assert_eq!(task.await.unwrap().1, HoldOutcome::Edited);
        }
    }

    #[tokio::test]
    async fn invalid_edit_keeps_the_item_held() {
        let hub = hub_on(&["d"]);
        let task = spawn_hold(&hub, "d", 1);
        until_held(&hub, "d", 1).await;
        let id = hub.held("d")[0].id;
        let bad = Verdict::Edited {
            head: "GET / HTTP/1.1\r\nX-A: a\0b\r\n\r\n".into(),
            body: None,
        };
        assert!(matches!(
            hub.decide("d", id, bad),
            Err(DecideError::Invalid(EditError::ControlCharacter {
                line: 2
            }))
        ));
        let absolute = Verdict::Edited {
            head: "GET http://elsewhere/ HTTP/1.1\r\n\r\n".into(),
            body: None,
        };
        assert!(matches!(
            hub.decide("d", id, absolute),
            Err(DecideError::Invalid(EditError::AbsoluteTarget))
        ));
        let big = Verdict::Edited {
            head: "POST / HTTP/1.1\r\n\r\n".into(),
            body: Some("x".repeat(crate::raw::MAX_EDIT_BODY + 1)),
        };
        assert!(matches!(
            hub.decide("d", id, big),
            Err(DecideError::Invalid(EditError::BodyTooLarge))
        ));
        assert_eq!(hub.held("d").len(), 1);
        assert!(!task.is_finished());
        hub.decide("d", id, Verdict::Forward).unwrap();
        assert_eq!(task.await.unwrap().1, HoldOutcome::Forwarded);
    }

    #[tokio::test]
    async fn response_edits_are_parsed_as_responses() {
        let hub = hub_on(&["d"]);
        let h = Arc::clone(&hub);
        let mut item = pending(1, "d");
        item.kind = HeldKind::Response;
        item.head = "HTTP/1.1 200 OK\r\n\r\n".into();
        let task = tokio::spawn(async move { h.hold("d", item).await });
        until_held(&hub, "d", 1).await;
        let id = hub.held("d")[0].id;
        let as_request = Verdict::Edited {
            head: "GET / HTTP/1.1\r\n\r\n".into(),
            body: None,
        };
        assert!(matches!(
            hub.decide("d", id, as_request),
            Err(DecideError::Invalid(_))
        ));
        let ok = Verdict::Edited {
            head: "HTTP/1.1 404 Not Found\r\n\r\n".into(),
            body: None,
        };
        hub.decide("d", id, ok).unwrap();
        assert_eq!(task.await.unwrap().1, HoldOutcome::Edited);
    }

    #[tokio::test]
    async fn version_bumps_on_every_change() {
        let hub = Arc::new(InterceptHub::new());
        let mut rx = hub.changes();
        let mut last = hub.version();
        let mut bumped = |hub: &InterceptHub| {
            let now = hub.version();
            let up = now > last;
            last = now;
            up
        };

        hub.set_config("d", Some(config(DEFAULT_AUTO_FORWARD)));
        assert!(bumped(&hub));
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();

        let t1 = spawn_hold(&hub, "d", 1);
        until_held(&hub, "d", 1).await;
        assert!(bumped(&hub));
        assert!(rx.has_changed().unwrap());

        let id = hub.held("d")[0].id;
        let bad = Verdict::Edited {
            head: "nonsense".into(),
            body: None,
        };
        assert!(hub.decide("d", id, bad).is_err());
        assert!(!bumped(&hub), "a refused edit changes nothing");

        hub.decide("d", id, Verdict::Forward).unwrap();
        assert!(bumped(&hub));
        t1.await.unwrap();

        let t2 = spawn_hold(&hub, "d", 2);
        until_held(&hub, "d", 1).await;
        assert!(bumped(&hub));
        hub.forward_all("d");
        assert!(bumped(&hub));
        t2.await.unwrap();

        let t3 = spawn_hold(&hub, "d", 3);
        until_held(&hub, "d", 1).await;
        assert!(bumped(&hub));
        hub.release_everything();
        assert!(bumped(&hub));
        t3.await.unwrap();

        hub.set_config("d", None);
        assert!(bumped(&hub));
        assert_eq!(*rx.borrow_and_update(), hub.version());
    }

    #[test]
    fn verdict_debug_shows_lengths_only() {
        let v = Verdict::Edited {
            head: "GET /?token=HEADSECRET HTTP/1.1\r\n\r\n".into(),
            body: Some("password=BODYSECRET".into()),
        };
        let s = format!("{v:?}");
        assert!(!s.contains("HEADSECRET"), "{s}");
        assert!(!s.contains("BODYSECRET"), "{s}");
        assert!(s.contains("bytes"), "{s}");
        let view = HeldBody::Text("password=BODYSECRET".into());
        assert!(!format!("{view:?}").contains("BODYSECRET"));
    }
}
