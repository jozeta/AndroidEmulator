//! The bounded flow store.
//!
//! At most `max_flows` flows, and at most `max_meta` bytes of everything but
//! bodies (texts, headers, originals kept by an edit with their bodies of
//! up to 1 MiB, trailers, per-flow overhead, counted by capacity): beyond
//! either the oldest flows are dropped and counted. Bodies stay in memory up
//! to `mem_body` each and `mem_total` together; larger ones go to spill
//! files (see `spill`) up to `max_body` each, `max_spill_total` together and
//! `max_open_spills` open at once, and never while the disk is below the
//! free-space floor. Beyond a cap a body is cut and flagged `truncated`.
//! Every change to a flow's row gives it a new `seq`, so the UI pulls only
//! what changed; `epoch` (new on `clear`, unique in the process) and the
//! oldest kept id tell it which rows to forget.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{self, Read, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use aws_lc_rs::digest;
use time::OffsetDateTime;

use crate::body::{BodySink, BodyState};
use crate::flow::{
    AppSource, BodyForm, BodyInfo, EditMark, FlowDetail, FlowId, FlowState, FlowSummary, Header,
    HoldOutcome, NewFlow, Original, Pull, Side, StoreLimits,
};
use crate::raw::{MAX_EDIT_BODY, RequestHead, ResponseHead};
use crate::session::{FlowRecord, SessionError};
use crate::spill::{CHECK_EVERY, Spill, SpillConfig, SpillKey};
use crate::ws::{MAX_WS_KEPT, MAX_WS_MESSAGE_KEPT, MAX_WS_MESSAGES, WsDir, WsMessage, WsPage};

/// Text cuts for fields the limits don't name (bytes, on a char boundary).
const MAX_SCHEME: usize = 32;
const MAX_METHOD: usize = 64;
const MAX_DEVICE: usize = 256;
const MAX_PACKAGE: usize = 256;
const MAX_HEADER_TEXT: usize = 256;
const MAX_ERROR: usize = 1024;
/// An original head (what the device or server sent before an edit): the
/// stored header bytes, the longest URL and the line overhead fit in it.
pub(crate) const MAX_ORIGINAL_HEAD: usize = 96 * 1024;
/// Rule names kept per flow, and the longest name.
pub(crate) const MAX_RULES: usize = 16;
pub(crate) const MAX_RULE_NAME: usize = 128;
/// Response trailers kept per flow: count and bytes (names plus values).
pub(crate) const MAX_TRAILERS: usize = 64;
pub(crate) const MAX_TRAILER_BYTES: usize = 8 * 1024;
/// Rows one pull returns at most.
const MAX_PULL: usize = 2000;
/// Fixed memory counted per flow and per remembered connection package
/// (the structs themselves, map and index entries).
const FLOW_OVERHEAD: usize = 512;
const CONN_OVERHEAD: usize = 64;
/// A body's sha256 in lower hex.
const SHA_HEX: usize = 64;
/// How long a load that failed may take to remove its spill folder.
const IMPORT_SHUTDOWN: std::time::Duration = std::time::Duration::from_secs(3);

/// Epochs come from one counter for the whole process, so a store that
/// replaces another (a loaded session) never repeats one.
static EPOCHS: AtomicU64 = AtomicU64::new(1);

fn next_epoch() -> u64 {
    EPOCHS.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the flow is no longer in the store")]
    UnknownFlow,
    #[error("large bodies can't be kept: {0}")]
    Io(String),
}

struct Flow {
    summary: FlowSummary,
    req_headers: Vec<Header>,
    res_headers: Vec<Header>,
    headers_truncated: bool,
    req: BodyState,
    res: BodyState,
    req_original: Option<Original>,
    res_original: Option<Original>,
    rules_applied: Vec<String>,
    req_hold: Option<HoldOutcome>,
    res_hold: Option<HoldOutcome>,
    trailers: Vec<Header>,
    /// WebSocket messages kept (at most `MAX_WS_MESSAGES` and
    /// `MAX_WS_KEPT` bytes), all seen, and the bytes the kept ones hold.
    ws: Vec<WsMessage>,
    ws_total: u64,
    ws_data: usize,
    /// What this flow counts in `State::meta_used`.
    meta: usize,
}

impl Flow {
    fn body(&self, side: Side) -> &BodyState {
        match side {
            Side::Request => &self.req,
            Side::Response => &self.res,
        }
    }

    fn body_mut(&mut self, side: Side) -> &mut BodyState {
        match side {
            Side::Request => &mut self.req,
            Side::Response => &mut self.res,
        }
    }

    /// Memory besides bodies, by capacity.
    fn measure(&self) -> usize {
        let s = &self.summary;
        let text = |t: &Option<String>| t.as_ref().map_or(0, String::capacity);
        let error = match &s.state {
            FlowState::Error(e) => e.capacity(),
            _ => 0,
        };
        FLOW_OVERHEAD
            + s.device.capacity()
            + text(&s.package)
            + s.method.capacity()
            + s.scheme.capacity()
            + s.host.capacity()
            + s.path.capacity()
            + text(&s.content_type)
            + error
            + headers_meta(&self.req_headers)
            + headers_meta(&self.res_headers)
            + text(&self.req.encoding)
            + text(&self.req.sha256)
            + text(&self.res.encoding)
            + text(&self.res.sha256)
            + original_meta(self.req_original.as_ref())
            + original_meta(self.res_original.as_ref())
            + self.rules_applied.capacity() * std::mem::size_of::<String>()
            + self
                .rules_applied
                .iter()
                .map(String::capacity)
                .sum::<usize>()
            + headers_meta(&self.trailers)
            + self.ws.capacity() * std::mem::size_of::<WsMessage>()
            + self.ws_data
    }

    fn original_mut(&mut self, side: Side) -> &mut Option<Original> {
        match side {
            Side::Request => &mut self.req_original,
            Side::Response => &mut self.res_original,
        }
    }

    /// Adds rule names (cut, without repeats) up to `MAX_RULES`.
    fn add_rules(&mut self, rules: &[String]) {
        for name in rules {
            if self.rules_applied.len() >= MAX_RULES {
                break;
            }
            let name = cut(name.clone(), MAX_RULE_NAME);
            if !self.rules_applied.contains(&name) {
                self.rules_applied.push(name);
            }
        }
        self.rules_applied.shrink_to_fit();
    }

    /// Spill disk this flow holds (raw files and decoded copies).
    fn spill_bytes(&self) -> u64 {
        [&self.req, &self.res]
            .iter()
            .map(|b| (if b.spilled { b.len } else { 0 }) + b.decoded.map_or(0, |d| d.0))
            .sum()
    }
}

/// Memory an original holds, by capacity.
fn original_meta(original: Option<&Original>) -> usize {
    original.map_or(0, |o| {
        std::mem::size_of::<Original>()
            + o.head.capacity()
            + o.body.as_ref().map_or(0, Vec::capacity)
    })
}

/// An original within the caps, without spare capacity: the head cut to
/// `MAX_ORIGINAL_HEAD`, a body over `MAX_EDIT_BODY` not kept.
fn kept_original(o: Original) -> Original {
    Original {
        body_changed: o.body_changed,
        head: cut(o.head, MAX_ORIGINAL_HEAD),
        body: o.body.filter(|b| b.len() <= MAX_EDIT_BODY).map(|mut b| {
            b.shrink_to_fit();
            b
        }),
    }
}

/// Keeps the first original (the message as it came from the network). A
/// later step that read the body fills in a body the first one lacked: an
/// unread body went on unchanged, so it is still the network's. The body
/// counts as changed when any step changed it.
fn keep_first(slot: &mut Option<Original>, new: Option<Original>) {
    match (slot.as_mut(), new) {
        (None, new) => *slot = new,
        (Some(kept), Some(new)) => {
            kept.body_changed |= new.body_changed;
            if kept.body.is_none() {
                kept.body = new.body;
            }
        }
        (Some(_), None) => {}
    }
}

fn headers_meta(headers: &Vec<Header>) -> usize {
    headers.capacity() * std::mem::size_of::<Header>()
        + headers
            .iter()
            .map(|h| h.name.capacity() + h.value.capacity())
            .sum::<usize>()
}

struct State {
    /// By id; ids grow, so the first entry is the oldest.
    flows: BTreeMap<u64, Flow>,
    /// Each flow's current seq, to pull changes in order.
    by_seq: BTreeMap<u64, u64>,
    next_id: u64,
    last_seq: u64,
    epoch: u64,
    dropped: u64,
    /// Bytes of bodies held in memory.
    mem_used: usize,
    /// Memory of everything else (flows and remembered packages).
    meta_used: usize,
    /// Disk of spill files, counted when the bytes are accepted.
    spill_used: u64,
    /// Spill files open for writing.
    open_spills: usize,
    /// Packages known per (device, connection), oldest first in `conn_order`.
    /// With how each was found (a redirect's is certain).
    conn_packages: HashMap<(String, u64), (String, AppSource)>,
    conn_order: VecDeque<(String, u64)>,
}

impl State {
    /// Gives the flow a new seq (its row changed).
    fn touch(&mut self, id: u64) {
        if let Some(flow) = self.flows.get_mut(&id) {
            self.by_seq.remove(&flow.summary.seq);
            self.last_seq += 1;
            flow.summary.seq = self.last_seq;
            self.by_seq.insert(self.last_seq, id);
        }
    }

    /// Counts the flow's memory again after a change.
    fn remeasure(&mut self, id: u64) {
        if let Some(flow) = self.flows.get_mut(&id) {
            let now = flow.measure();
            self.meta_used = self.meta_used.saturating_sub(flow.meta) + now;
            flow.meta = now;
        }
    }

    fn oldest_id(&self) -> FlowId {
        FlowId(self.flows.keys().next().copied().unwrap_or(self.next_id))
    }
}

pub(crate) struct Inner {
    limits: StoreLimits,
    read_only: bool,
    state: RwLock<State>,
    spill: Spill,
    /// Woken whenever a connection's package is set.
    conn_set: tokio::sync::Notify,
}

/// How a chunk would be stored.
enum Mode {
    /// Appended in memory; the buffer grows to `cap` first when needed.
    Memory { cap: usize },
    /// Appended to the body's open spill file.
    Spilled,
    /// The body (`held` bytes in a buffer of `held_cap`) moves from memory
    /// to a new spill file.
    Move { held: usize, held_cap: usize },
}

/// The capacity an in-memory body grows to for `take` more bytes:
/// geometric (so many small chunks don't copy the body each time), never
/// past `mem_body`, and only as far as `mem_total` allows (else exact).
/// `None` when even the exact size doesn't fit.
fn grown_capacity(
    len: usize,
    cap: usize,
    take: usize,
    limits: &StoreLimits,
    mem_used: usize,
) -> Option<usize> {
    let need = len + take;
    if need > limits.mem_body {
        return None;
    }
    if need <= cap {
        return Some(cap);
    }
    let geometric = need.max(cap.saturating_mul(2)).min(limits.mem_body);
    [geometric, need]
        .into_iter()
        .find(|&target| mem_used + (target - cap) <= limits.mem_total)
}

/// Memory one remembered connection package holds: its key twice (map and
/// order queue), the package and a fixed overhead.
fn conn_meta(device_cap: usize, pkg_cap: usize) -> usize {
    CONN_OVERHEAD + 2 * device_cap + pkg_cap
}

impl Inner {
    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Removes a flow and everything it holds; counts it as dropped.
    fn drop_flow(&self, st: &mut State, id: u64, flow: Flow) {
        st.by_seq.remove(&flow.summary.seq);
        st.mem_used = st
            .mem_used
            .saturating_sub(flow.req.mem.capacity() + flow.res.mem.capacity());
        st.meta_used = st.meta_used.saturating_sub(flow.meta);
        st.spill_used = st.spill_used.saturating_sub(flow.spill_bytes());
        let open = usize::from(flow.req.open) + usize::from(flow.res.open);
        st.open_spills = st.open_spills.saturating_sub(open);
        self.remove_files(id, &flow);
        st.dropped += 1;
    }

    /// Drops the oldest flows while `over` says the store is over a budget,
    /// but never `keep` (nor anything newer than it). Returns whether it is
    /// still over.
    fn evict_front_while(
        &self,
        st: &mut State,
        keep: Option<u64>,
        over: impl Fn(&State) -> bool,
    ) -> bool {
        while over(st) {
            let Some(front) = st.flows.keys().next().copied() else {
                return true;
            };
            if Some(front) == keep {
                return true;
            }
            if let Some(flow) = st.flows.remove(&front) {
                self.drop_flow(st, front, flow);
            }
        }
        false
    }

    /// Makes room on disk for `incoming` spill bytes of flow `id` by dropping
    /// older flows, but only when dropping them all would make enough room.
    fn evict_for_spill(&self, st: &mut State, id: u64, incoming: u64) {
        let max = self.limits.max_spill_total;
        if st.spill_used + incoming <= max {
            return;
        }
        let older: u64 = st.flows.range(..id).map(|(_, f)| f.spill_bytes()).sum();
        if st.spill_used.saturating_sub(older) + incoming <= max {
            self.evict_front_while(st, Some(id), |st| st.spill_used + incoming > max);
        }
    }

    /// Keeps the metadata budget after flow `id` grew: drops older flows
    /// when that makes room, else lets go of that flow's original bodies,
    /// then its trailers, then cuts its headers (older flows are never
    /// dropped in vain).
    fn fit_meta(&self, st: &mut State, id: u64) {
        let max = self.limits.max_meta;
        if st.meta_used <= max {
            return;
        }
        let older: usize = st.flows.range(..id).map(|(_, f)| f.meta).sum();
        if st.meta_used.saturating_sub(older) <= max {
            self.evict_front_while(st, Some(id), |st| st.meta_used > max);
            return;
        }
        while st.meta_used > max {
            let Some(flow) = st.flows.get_mut(&id) else {
                return;
            };
            // One step at a time: an original body (request first), the
            // trailers, then one header. `any` stops after the first body
            // it lets go of.
            let let_go_of_body = |flow: &mut Flow| {
                [Side::Request, Side::Response].into_iter().any(|side| {
                    flow.original_mut(side)
                        .as_mut()
                        .and_then(|o| o.body.take())
                        .is_some()
                })
            };
            if let_go_of_body(flow) {
                // Measured again below.
            } else if !flow.trailers.is_empty() {
                flow.trailers = Vec::new();
            } else if flow.res_headers.pop().is_some() {
                flow.res_headers.shrink_to_fit();
                flow.headers_truncated = true;
            } else if flow.req_headers.pop().is_some() {
                flow.req_headers.shrink_to_fit();
                flow.headers_truncated = true;
            } else {
                return;
            }
            st.remeasure(id);
        }
    }

    /// Stores what fits of `chunk` for the body and counts all of it;
    /// returns how many leading bytes were stored. Never blocks on disk.
    pub(crate) fn sink_write(&self, id: FlowId, side: Side, chunk: &[u8]) -> usize {
        let limits = &self.limits;
        let mut guard = self.write();
        let st = &mut *guard;
        let seen = chunk.len() as u64;
        // What fits by the per-body cap, and where it would go.
        let (mut take, mode) = {
            let Some(flow) = st.flows.get_mut(&id.0) else {
                return 0;
            };
            match side {
                Side::Request => flow.summary.req_size = flow.summary.req_size.saturating_add(seen),
                Side::Response => {
                    flow.summary.res_size = flow.summary.res_size.saturating_add(seen)
                }
            }
            let body = flow.body(side);
            if body.truncated {
                (0, Mode::Spilled)
            } else {
                let room = limits.max_body.saturating_sub(body.len);
                let take = usize::try_from(room).map_or(chunk.len(), |r| r.min(chunk.len()));
                let mode = if body.spilled {
                    Mode::Spilled
                } else if let Some(cap) = grown_capacity(
                    body.mem.len(),
                    body.mem.capacity(),
                    take,
                    limits,
                    st.mem_used,
                ) {
                    Mode::Memory { cap }
                } else {
                    Mode::Move {
                        held: body.mem.len(),
                        held_cap: body.mem.capacity(),
                    }
                };
                (take, mode)
            }
        };
        let mut cut = take < chunk.len();
        let mut refused = false;
        if take > 0 {
            let held = match mode {
                Mode::Memory { .. } => None,
                Mode::Spilled => Some(0),
                Mode::Move { held, .. } => Some(held),
            };
            if let Some(held) = held {
                if matches!(mode, Mode::Move { .. }) && st.open_spills >= limits.max_open_spills {
                    refused = true;
                } else {
                    // Disk budget: older flows go first when that makes
                    // room, else the body is cut.
                    let max = limits.max_spill_total;
                    let incoming = (held + take) as u64;
                    self.evict_for_spill(st, id.0, incoming);
                    let left = max.saturating_sub(st.spill_used);
                    let allowed =
                        usize::try_from(left.saturating_sub(held as u64)).unwrap_or(usize::MAX);
                    if left < held as u64 || allowed == 0 {
                        refused = true;
                    } else if allowed < take {
                        take = allowed;
                        cut = true;
                    }
                }
            }
        }
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return 0;
        };
        let body = flow.body_mut(side);
        let key = SpillKey::raw(id.0, side);
        let mut stored = 0;
        if refused {
            body.truncated = true;
        } else if take > 0 {
            let part = &chunk[..take];
            match mode {
                Mode::Memory { cap } => {
                    let before = body.mem.capacity();
                    if cap > before {
                        body.mem.reserve_exact(cap - body.mem.len());
                    }
                    body.mem.extend_from_slice(part);
                    st.mem_used = st.mem_used.saturating_sub(before) + body.mem.capacity();
                    stored = take;
                }
                Mode::Spilled => match self.spill.write(key, part.to_vec(), false) {
                    Ok(()) => {
                        st.spill_used += take as u64;
                        stored = take;
                    }
                    Err(_) => body.truncated = true,
                },
                Mode::Move { held, held_cap } => {
                    // Too large for memory: the whole body moves to its file.
                    let mut bytes = std::mem::take(&mut body.mem);
                    bytes.reserve_exact(take);
                    bytes.extend_from_slice(part);
                    match self.spill.write(key, bytes, true) {
                        Ok(()) => {
                            body.spilled = true;
                            body.open = true;
                            st.open_spills += 1;
                            st.mem_used = st.mem_used.saturating_sub(held_cap);
                            st.spill_used += (held + take) as u64;
                            stored = take;
                        }
                        Err(mut back) => {
                            back.truncate(held);
                            back.shrink_to_fit();
                            st.mem_used = st.mem_used.saturating_sub(held_cap) + back.capacity();
                            body.mem = back;
                            body.truncated = true;
                        }
                    }
                }
            }
        }
        if cut {
            body.truncated = true;
        }
        body.len += stored as u64;
        st.touch(id.0);
        stored
    }

    /// Keeps a response's trailers (in order, up to `MAX_TRAILERS` and
    /// `MAX_TRAILER_BYTES`), replacing earlier ones.
    pub(crate) fn set_trailers(&self, id: FlowId, trailers: Vec<Header>) {
        let (trailers, _) = cap_list(trailers, MAX_TRAILERS, MAX_TRAILER_BYTES);
        let mut guard = self.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        flow.trailers = trailers;
        st.remeasure(id.0);
        st.touch(id.0);
        self.fit_meta(st, id.0);
    }

    /// Records the finished body's hash and closes its spill file.
    pub(crate) fn sink_close(&self, id: FlowId, side: Side, sha256: String) {
        let mut guard = self.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        let body = flow.body_mut(side);
        body.sha256 = Some(sha256);
        if std::mem::replace(&mut body.open, false) {
            st.open_spills = st.open_spills.saturating_sub(1);
            self.spill.close(SpillKey::raw(id.0, side));
        }
        st.remeasure(id.0);
        self.fit_meta(st, id.0);
    }

    /// The body as the UI sees it; a spill file the writer could not fill
    /// shows as cut at what is on disk.
    fn body_info(&self, id: u64, body: &BodyState, side: Side) -> BodyInfo {
        let mut info = body.info();
        if body.spilled
            && let Some(on_disk) = self.spill.short(SpillKey::raw(id, side))
            && on_disk < info.len
        {
            info.len = on_disk;
            info.truncated = true;
            info.sha256 = None;
        }
        info
    }

    fn remove_files(&self, id: u64, flow: &Flow) {
        for side in [Side::Request, Side::Response] {
            let body = flow.body(side);
            if body.spilled {
                self.spill.remove(SpillKey::raw(id, side));
            }
            if body.decoded.is_some() {
                self.spill.remove(SpillKey::decoded(id, side));
            }
        }
    }
}

/// The flows of one proxy engine (or of a loaded session). Shared with
/// `Arc`; every method takes `&self`.
pub struct FlowStore {
    inner: Arc<Inner>,
}

impl fmt::Debug for FlowStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.inner.read();
        f.debug_struct("FlowStore")
            .field("flows", &st.flows.len())
            .field("epoch", &st.epoch)
            .field("dropped", &st.dropped)
            .field("mem_used", &st.mem_used)
            .field("meta_used", &st.meta_used)
            .field("spill_used", &st.spill_used)
            .field("read_only", &self.inner.read_only)
            .finish()
    }
}

impl FlowStore {
    /// A store spilling to `spill_dir`, which is created owner-only (0700)
    /// and removed when the store is dropped. Without a usable folder bodies
    /// are cut at what fits in memory.
    pub fn new(spill_dir: PathBuf, limits: StoreLimits) -> FlowStore {
        FlowStore::with_spill(spill_dir, limits, SpillConfig::default())
    }

    pub(crate) fn with_spill(
        spill_dir: PathBuf,
        limits: StoreLimits,
        cfg: SpillConfig,
    ) -> FlowStore {
        FlowStore::build(spill_dir, limits, cfg, false)
    }

    fn build(
        spill_dir: PathBuf,
        limits: StoreLimits,
        cfg: SpillConfig,
        read_only: bool,
    ) -> FlowStore {
        FlowStore {
            inner: Arc::new(Inner {
                limits,
                read_only,
                state: RwLock::new(State {
                    flows: BTreeMap::new(),
                    by_seq: BTreeMap::new(),
                    next_id: 1,
                    last_seq: 0,
                    epoch: next_epoch(),
                    dropped: 0,
                    mem_used: 0,
                    meta_used: 0,
                    spill_used: 0,
                    open_spills: 0,
                    conn_packages: HashMap::new(),
                    conn_order: VecDeque::new(),
                }),
                spill: Spill::start(spill_dir, cfg),
                conn_set: tokio::sync::Notify::new(),
            }),
        }
    }

    /// Adds a flow, dropping the oldest when the store is full by count or
    /// by metadata memory. Text is cut to the limits; a package known for
    /// the connection is applied. A read-only store adds nothing (the id
    /// returned, 0, names no flow).
    pub fn begin(&self, new: NewFlow, req_headers: Vec<Header>) -> FlowId {
        let inner = &self.inner;
        if inner.read_only {
            return FlowId(0);
        }
        let limits = &inner.limits;
        let (req_headers, headers_truncated) = cap_headers(req_headers, limits);
        let req = BodyState {
            encoding: header_text(&req_headers, "content-encoding"),
            ..BodyState::default()
        };
        let scheme = cut(new.scheme, MAX_SCHEME);
        let host = cut(new.host, limits.max_url.saturating_sub(scheme.len() + 3));
        let path = cut(
            new.path,
            limits.max_url.saturating_sub(scheme.len() + 3 + host.len()),
        );
        let device = cut(new.device, MAX_DEVICE);
        let method = cut(new.method, MAX_METHOD);

        let mut guard = inner.write();
        let st = &mut *guard;
        let id = st.next_id;
        st.next_id += 1;
        let (package, app_source) = match st.conn_packages.get(&(device.clone(), new.conn)) {
            Some((p, source)) => (Some(p.clone()), *source),
            None => (None, AppSource::Inferred),
        };
        let mut flow = Flow {
            summary: FlowSummary {
                id: FlowId(id),
                seq: 0,
                conn: new.conn,
                started: new.started,
                device,
                package,
                app_source,
                method,
                scheme,
                host,
                path,
                status: None,
                content_type: None,
                req_size: 0,
                res_size: 0,
                duration_ms: None,
                state: FlowState::Pending,
                transport: new.transport,
                protocol: new.protocol,
                origin: new.origin,
                req_edit: EditMark::default(),
                res_edit: EditMark::default(),
                ws_messages: 0,
            },
            req_headers,
            res_headers: Vec::new(),
            headers_truncated,
            req,
            res: BodyState::default(),
            req_original: None,
            res_original: None,
            rules_applied: Vec::new(),
            req_hold: None,
            res_hold: None,
            trailers: Vec::new(),
            ws: Vec::new(),
            ws_total: 0,
            ws_data: 0,
            meta: 0,
        };
        flow.meta = flow.measure();
        let max_flows = limits.max_flows.max(1);
        inner.evict_front_while(st, None, |st| st.flows.len() >= max_flows);
        st.meta_used += flow.meta;
        st.flows.insert(id, flow);
        st.touch(id);
        // The metadata budget: older flows go when that makes room.
        inner.fit_meta(st, id);
        FlowId(id)
    }

    /// The sink for one side's body. One per side: a second one, or one for
    /// a flow no longer kept, stores nothing.
    pub fn body_sink(&self, id: FlowId, side: Side) -> BodySink {
        if self.inner.read_only {
            return BodySink::new(None, id, side);
        }
        let mut st = self.inner.write();
        let live = st.flows.get_mut(&id.0).is_some_and(|flow| {
            let body = flow.body_mut(side);
            !std::mem::replace(&mut body.sink_taken, true)
        });
        BodySink::new(live.then(|| Arc::clone(&self.inner)), id, side)
    }

    /// Records a response's status and headers (a later one, after a 1xx,
    /// replaces them).
    pub fn respond(&self, id: FlowId, status: u16, headers: Vec<Header>) {
        if self.inner.read_only {
            return;
        }
        let (headers, truncated) = cap_headers(headers, &self.inner.limits);
        let content_type = header_text(&headers, "content-type");
        let encoding = header_text(&headers, "content-encoding");
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        flow.summary.status = Some(status);
        flow.summary.content_type = content_type;
        flow.res.encoding = encoding;
        flow.res_headers = headers;
        flow.headers_truncated |= truncated;
        st.remeasure(id.0);
        st.touch(id.0);
        self.inner.fit_meta(st, id.0);
    }

    /// Records one WebSocket message of flow `id`: counted always (and its
    /// size added to the flow's), kept while the flow holds fewer than
    /// `MAX_WS_MESSAGES` and `MAX_WS_KEPT` bytes and the metadata budget has
    /// room (older flows go when that makes it). At most
    /// `MAX_WS_MESSAGE_KEPT` bytes of it are kept.
    pub fn push_ws(&self, id: FlowId, m: WsMessage) {
        if self.inner.read_only {
            return;
        }
        let mut m = m;
        m.data.truncate(MAX_WS_MESSAGE_KEPT);
        m.data.shrink_to_fit();
        let max = self.inner.limits.max_meta;
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        flow.ws_total = flow.ws_total.saturating_add(1);
        flow.summary.ws_messages = u32::try_from(flow.ws_total).unwrap_or(u32::MAX);
        match m.dir {
            WsDir::ToServer => flow.summary.req_size = flow.summary.req_size.saturating_add(m.len),
            WsDir::ToClient => flow.summary.res_size = flow.summary.res_size.saturating_add(m.len),
        }
        let data = m.data.len();
        if flow.ws.len() < MAX_WS_MESSAGES && flow.ws_data + data <= MAX_WS_KEPT {
            flow.ws_data += data;
            flow.ws.push(m);
            st.remeasure(id.0);
            if st.meta_used > max {
                let older: usize = st.flows.range(..id.0).map(|(_, f)| f.meta).sum();
                if st.meta_used.saturating_sub(older) <= max {
                    self.inner
                        .evict_front_while(st, Some(id.0), |st| st.meta_used > max);
                } else if let Some(flow) = st.flows.get_mut(&id.0) {
                    // No room even alone: counted, not kept.
                    flow.ws.pop();
                    flow.ws_data -= data;
                    st.remeasure(id.0);
                }
            }
        }
        st.touch(id.0);
    }

    /// Up to `max` of flow `id`'s kept WebSocket messages from index
    /// `from`, with the counts (empty for a flow no longer kept).
    pub fn ws_page(&self, id: FlowId, from: usize, max: usize) -> WsPage {
        let st = self.inner.read();
        let Some(flow) = st.flows.get(&id.0) else {
            return WsPage::default();
        };
        let kept = flow.ws.len();
        WsPage {
            messages: flow.ws.iter().skip(from).take(max).cloned().collect(),
            total: flow.ws_total,
            kept,
            dropped: flow.ws_total.saturating_sub(kept as u64),
        }
    }

    pub fn finish(&self, id: FlowId, state: FlowState) {
        if self.inner.read_only {
            return;
        }
        let state = match state {
            FlowState::Error(text) => FlowState::Error(cut(text, MAX_ERROR)),
            other => other,
        };
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        let elapsed = (OffsetDateTime::now_utc() - flow.summary.started).whole_milliseconds();
        flow.summary.duration_ms = Some(u64::try_from(elapsed.max(0)).unwrap_or(u64::MAX));
        flow.summary.state = state;
        st.remeasure(id.0);
        st.touch(id.0);
        self.inner.fit_meta(st, id.0);
    }

    /// Names the app behind one connection of a device (an inferred label,
    /// see `FlowSummary::package`): set on the flows
    /// already seen on it and remembered for later ones. A connection a
    /// redirect named keeps that name.
    pub fn set_package_for_conn(&self, device: &str, conn: u64, pkg: String) {
        self.set_package_from(device, conn, pkg, AppSource::Inferred);
    }

    /// Names the app behind one connection of a device with certainty: it
    /// came through the app's redirect (M7 F21, D21.8).
    pub fn set_redirect_package_for_conn(&self, device: &str, conn: u64, pkg: String) {
        self.set_package_from(device, conn, pkg, AppSource::Redirect);
    }

    fn set_package_from(&self, device: &str, conn: u64, pkg: String, source: AppSource) {
        if self.inner.read_only {
            return;
        }
        let pkg = cut(pkg, MAX_PACKAGE);
        // Cut like `FlowSummary::device`, so the two match.
        let device = cut(device.to_string(), MAX_DEVICE);
        let limits = &self.inner.limits;
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let key = (device, conn);
        if source == AppSource::Inferred
            && st
                .conn_packages
                .get(&key)
                .is_some_and(|(_, s)| *s == AppSource::Redirect)
        {
            return;
        }
        let added = conn_meta(key.0.capacity(), pkg.capacity());
        match st.conn_packages.insert(key.clone(), (pkg.clone(), source)) {
            Some((old, _)) => {
                st.meta_used = st
                    .meta_used
                    .saturating_sub(conn_meta(key.0.capacity(), old.capacity()))
                    + added;
            }
            None => {
                st.meta_used += added;
                st.conn_order.push_back(key.clone());
                while st.conn_order.len() > limits.max_flows.max(1) {
                    pop_conn(st);
                }
            }
        }
        let (device, _) = key;
        let changed: Vec<u64> = st
            .flows
            .iter_mut()
            .filter(|(_, f)| {
                f.summary.conn == conn
                    && f.summary.device == device
                    && (f.summary.package.as_deref() != Some(pkg.as_str())
                        || f.summary.app_source != source)
            })
            .map(|(id, f)| {
                f.summary.package = Some(pkg.clone());
                f.summary.app_source = source;
                *id
            })
            .collect();
        for id in changed {
            st.remeasure(id);
            st.touch(id);
        }
        // Over the budget: flows go when dropping them makes room, else the
        // oldest remembered packages do.
        let max = limits.max_meta;
        while st.meta_used > max {
            let flows: usize = st.flows.values().map(|f| f.meta).sum();
            if st.meta_used.saturating_sub(flows) <= max {
                self.inner
                    .evict_front_while(st, None, |st| st.meta_used > max);
                break;
            }
            if st.conn_order.is_empty() {
                break;
            }
            pop_conn(st);
        }
        drop(guard);
        self.inner.conn_set.notify_waiters();
    }

    /// The package known for one connection of a device, if any.
    pub fn conn_package(&self, device: &str, conn: u64) -> Option<String> {
        let device = cut(device.to_string(), MAX_DEVICE);
        self.inner
            .read()
            .conn_packages
            .get(&(device, conn))
            .map(|(p, _)| p.clone())
    }

    /// The package of one connection, waiting up to `wait` for it to be
    /// set (`set_package_for_conn`); `None` when it wasn't in time. A
    /// read-only store never learns one, so it doesn't wait.
    pub async fn wait_conn_package(
        &self,
        device: &str,
        conn: u64,
        wait: std::time::Duration,
    ) -> Option<String> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Registered before the check, so a set in between still wakes it.
            let notified = self.inner.conn_set.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(pkg) = self.conn_package(device, conn) {
                return Some(pkg);
            }
            if self.inner.read_only || tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.conn_package(device, conn);
            }
        }
    }

    /// Replaces a request's method, path and headers with what was sent
    /// after an edit (host and scheme stay: the destination can't be
    /// edited), adds `mark` to its edit marks and `rules` to the rule names,
    /// and keeps `original` unless an earlier edit already kept one (the
    /// first is what the device sent). The original counts against the
    /// metadata budget like headers do. A read-only store ignores it.
    pub fn edit_request(
        &self,
        id: FlowId,
        head: &RequestHead,
        mark: EditMark,
        original: Option<Original>,
        rules: &[String],
    ) {
        if self.inner.read_only {
            return;
        }
        let limits = &self.inner.limits;
        let (headers, truncated) = cap_headers(head.headers.clone(), limits);
        let encoding = header_text(&headers, "content-encoding");
        let method = cut(head.method.clone(), MAX_METHOD);
        let original = original.map(kept_original);
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        let s = &mut flow.summary;
        let room = limits
            .max_url
            .saturating_sub(s.scheme.len() + 3 + s.host.len());
        s.path = cut(head.target.clone(), room);
        s.method = method;
        s.req_edit = s.req_edit.union(mark);
        flow.req_headers = headers;
        flow.headers_truncated |= truncated;
        flow.req.encoding = encoding;
        keep_first(&mut flow.req_original, original);
        flow.add_rules(rules);
        st.remeasure(id.0);
        st.touch(id.0);
        self.inner.fit_meta(st, id.0);
    }

    /// Replaces a response's status and headers with what was sent after
    /// an edit; marks, rules and the original as in `edit_request`.
    pub fn edit_response(
        &self,
        id: FlowId,
        head: &ResponseHead,
        mark: EditMark,
        original: Option<Original>,
        rules: &[String],
    ) {
        if self.inner.read_only {
            return;
        }
        let (headers, truncated) = cap_headers(head.headers.clone(), &self.inner.limits);
        let content_type = header_text(&headers, "content-type");
        let encoding = header_text(&headers, "content-encoding");
        let original = original.map(kept_original);
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        let s = &mut flow.summary;
        s.status = Some(head.status);
        s.content_type = content_type;
        s.res_edit = s.res_edit.union(mark);
        flow.res_headers = headers;
        flow.headers_truncated |= truncated;
        flow.res.encoding = encoding;
        keep_first(&mut flow.res_original, original);
        flow.add_rules(rules);
        st.remeasure(id.0);
        st.touch(id.0);
        self.inner.fit_meta(st, id.0);
    }

    /// Adds `names` to the flow's rule names without marking it edited (a
    /// note such as `RULES_TIMED_OUT`: rules ran but the flow went on as it
    /// came). A read-only store ignores it.
    pub fn note_rules(&self, id: FlowId, names: &[String]) {
        if self.inner.read_only {
            return;
        }
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        flow.add_rules(names);
        st.remeasure(id.0);
        st.touch(id.0);
        self.inner.fit_meta(st, id.0);
    }

    /// A copy of one side's kept original body (for a session save).
    pub(crate) fn original_body(&self, id: FlowId, side: Side) -> Option<Vec<u8>> {
        let st = self.inner.read();
        let flow = st.flows.get(&id.0)?;
        let original = match side {
            Side::Request => flow.req_original.as_ref(),
            Side::Response => flow.res_original.as_ref(),
        };
        original?.body.clone()
    }

    /// Records what happened to one side held at a breakpoint.
    pub fn set_hold(&self, id: FlowId, side: Side, outcome: HoldOutcome) {
        if self.inner.read_only {
            return;
        }
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        match side {
            Side::Request => flow.req_hold = Some(outcome),
            Side::Response => flow.res_hold = Some(outcome),
        }
        st.touch(id.0);
    }

    /// Records a response's trailers (in order, at most 64 and 8 KiB;
    /// beyond either the rest is left out). They count against the
    /// metadata budget.
    pub fn set_trailers(&self, id: FlowId, trailers: Vec<Header>) {
        if self.inner.read_only {
            return;
        }
        self.inner.set_trailers(id, trailers);
    }

    /// The rows changed after `seq`, at most `max` (and at most 2000),
    /// oldest change first. Continue with `next_seq`; on a new `epoch` start
    /// over, and forget rows below `oldest_id`.
    pub fn summaries_since(&self, seq: u64, max: usize) -> Pull {
        let st = self.inner.read();
        let mut rows = Vec::new();
        let mut next_seq = seq;
        for (&s, id) in st
            .by_seq
            .range((Bound::Excluded(seq), Bound::Unbounded))
            .take(max.min(MAX_PULL))
        {
            if let Some(flow) = st.flows.get(id) {
                rows.push(flow.summary.clone());
            }
            next_seq = s;
        }
        Pull {
            rows,
            next_seq,
            epoch: st.epoch,
            oldest_id: st.oldest_id(),
        }
    }

    pub fn detail(&self, id: FlowId) -> Option<FlowDetail> {
        let st = self.inner.read();
        let flow = st.flows.get(&id.0)?;
        Some(FlowDetail {
            summary: flow.summary.clone(),
            req_headers: flow.req_headers.clone(),
            res_headers: flow.res_headers.clone(),
            headers_truncated: flow.headers_truncated,
            req_body: self.inner.body_info(id.0, &flow.req, Side::Request),
            res_body: self.inner.body_info(id.0, &flow.res, Side::Response),
            req_original: flow.req_original.clone(),
            res_original: flow.res_original.clone(),
            rules_applied: flow.rules_applied.clone(),
            req_hold: flow.req_hold,
            res_hold: flow.res_hold,
            trailers: flow.trailers.clone(),
        })
    }

    /// Up to `len` bytes of a stored body from `offset` (empty past the
    /// end): the inspector's first page and every "Load more". `None` when
    /// the flow is gone, there is no decoded copy, or its file can't be read.
    /// Reads a spill file synchronously (meant for pages of about 1 MiB);
    /// bytes still queued for the writer are not there yet.
    pub fn body(
        &self,
        id: FlowId,
        side: Side,
        form: BodyForm,
        offset: u64,
        len: usize,
    ) -> Option<Vec<u8>> {
        let (key, stored) = {
            let st = self.inner.read();
            let flow = st.flows.get(&id.0)?;
            let body = flow.body(side);
            match form {
                BodyForm::Raw if !body.spilled => {
                    let start = usize::try_from(offset)
                        .unwrap_or(usize::MAX)
                        .min(body.mem.len());
                    let end = start.saturating_add(len).min(body.mem.len());
                    return Some(body.mem[start..end].to_vec());
                }
                BodyForm::Raw => (
                    SpillKey::raw(id.0, side),
                    self.inner.body_info(id.0, body, side).len,
                ),
                BodyForm::Decoded => (SpillKey::decoded(id.0, side), body.decoded?.0),
            }
        };
        if offset >= stored {
            return Some(Vec::new());
        }
        let want = usize::try_from(stored - offset).map_or(len, |left| left.min(len));
        match self.inner.spill.read(key, offset, want) {
            Ok(bytes) => Some(bytes),
            // The writer hasn't created the file yet: nothing on disk so far.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && !key.decoded
                    && self.inner.spill.short(key).is_none() =>
            {
                Some(Vec::new())
            }
            Err(e) => {
                tracing::warn!(file = %key.file_name(), error = %e, "could not read a flow spill file");
                None
            }
        }
    }

    /// Keeps a decoded copy of a body (read from `decoded`, for example a
    /// gzip decoder over the raw bytes) in its own spill file, cut at
    /// `max_body`: a compression bomb stops there. Its real size counts
    /// against the spill disk budget (older flows go when that makes room,
    /// else the copy is cut; in a read-only store no flow ever goes, the
    /// copy is cut). Replaces an earlier copy. Refused while the
    /// disk is low. Blocking: run it on a worker thread.
    pub fn store_decoded(
        &self,
        id: FlowId,
        side: Side,
        decoded: impl Read,
    ) -> Result<(), StoreError> {
        let inner = &self.inner;
        let key = SpillKey::decoded(id.0, side);
        let path = inner.spill.path(key);
        if !inner.spill.usable() {
            return Err(StoreError::Io("no private folder for them".into()));
        }
        // Take the old copy (ours) out.
        let epoch = {
            let mut guard = inner.write();
            let st = &mut *guard;
            let flow = st.flows.get_mut(&id.0).ok_or(StoreError::UnknownFlow)?;
            if let Some((old, _)) = flow.body_mut(side).decoded.take() {
                st.spill_used = st.spill_used.saturating_sub(old);
                remove_file_quietly(&path);
            }
            st.epoch
        };
        if inner.spill.check_disk_now() {
            return Err(StoreError::Io(
                "less than 1 GiB of disk space is free".into(),
            ));
        }
        let (file, mut len, mut truncated) = write_capped(&path, decoded, inner.limits.max_body)
            .map_err(|e| StoreError::Io(e.to_string()))?;
        let mut guard = inner.write();
        let st = &mut *guard;
        if st.epoch != epoch || !st.flows.contains_key(&id.0) {
            // Dropped or cleared meanwhile; the file is ours.
            drop(guard);
            drop(file);
            remove_file_quietly(&path);
            return Err(StoreError::UnknownFlow);
        }
        // A read-only store (a loaded session) never drops a flow: the copy
        // is cut at what is left instead.
        if !inner.read_only {
            inner.evict_for_spill(st, id.0, len);
        }
        let left = inner.limits.max_spill_total.saturating_sub(st.spill_used);
        if len > left {
            if let Err(e) = file.set_len(left) {
                drop(guard);
                drop(file);
                remove_file_quietly(&path);
                return Err(StoreError::Io(e.to_string()));
            }
            len = left;
            truncated = true;
        }
        drop(file);
        if let Some(flow) = st.flows.get_mut(&id.0) {
            flow.body_mut(side).decoded = Some((len, truncated));
            st.spill_used += len;
        }
        Ok(())
    }

    /// The ids of every flow kept, oldest first.
    pub fn ids(&self) -> Vec<FlowId> {
        self.inner
            .read()
            .flows
            .keys()
            .map(|&id| FlowId(id))
            .collect()
    }

    /// The ids of the flows kept from `device`, oldest first.
    pub fn ids_of_device(&self, device: &str) -> Vec<FlowId> {
        self.inner
            .read()
            .flows
            .iter()
            .filter(|(_, f)| f.summary.device == device)
            .map(|(&id, _)| FlowId(id))
            .collect()
    }

    /// Flows dropped because the store was full (since the last `clear`).
    pub fn dropped(&self) -> u64 {
        self.inner.read().dropped
    }

    /// Forgets every flow and removes their spill files; gives the store a
    /// new `epoch`. Ids keep growing, so an old id never names a new flow.
    /// Remembered connection packages stay (connections outlive a clear).
    /// A read-only store (a loaded session) is never cleared.
    pub fn clear(&self) {
        if self.inner.read_only {
            return;
        }
        let mut guard = self.inner.write();
        let st = &mut *guard;
        st.flows.clear();
        st.by_seq.clear();
        st.mem_used = 0;
        st.spill_used = 0;
        st.open_spills = 0;
        st.dropped = 0;
        st.epoch = next_epoch();
        st.meta_used = st
            .conn_packages
            .iter()
            .map(|(k, (p, _))| conn_meta(k.0.capacity(), p.capacity()))
            .sum();
        self.inner.spill.remove_below(st.next_id);
    }

    /// `(epoch, last change)`: it differs from an earlier reading exactly
    /// when a row changed or the store was cleared since (a cheap poll for
    /// "flows changed").
    pub fn version(&self) -> (u64, u64) {
        let st = self.inner.read();
        (st.epoch, st.last_seq)
    }

    /// Ends the spill writer after the writes queued so far and removes the
    /// spill folder, waiting at most `wait` (blocking: at app exit, on a
    /// worker thread); whether it finished. Bodies stored afterwards stay
    /// in memory and are cut there.
    pub fn shutdown(&self, wait: std::time::Duration) -> bool {
        self.inner.spill.shutdown(wait)
    }

    /// A store loaded from a session file (no live traffic).
    pub fn read_only(&self) -> bool {
        self.inner.read_only
    }

    /// Blocks until every spill write queued so far is on disk (for a
    /// session save, and tests). Not for the async path.
    pub fn sync(&self) {
        self.inner.spill.sync();
    }

    #[cfg(test)]
    pub(crate) fn mem_used(&self) -> usize {
        self.inner.read().mem_used
    }

    #[cfg(test)]
    pub(crate) fn meta_used(&self) -> usize {
        self.inner.read().meta_used
    }

    #[cfg(test)]
    pub(crate) fn spill_used(&self) -> u64 {
        self.inner.read().spill_used
    }
}

/// Where a loaded flow's body comes from: copies the body of the file's
/// flow `file_id` into the writer and says whether the file holds one. An
/// error stops the whole load.
pub(crate) type BodySource<'a> =
    dyn FnMut(u64, Side, &mut dyn Write) -> Result<bool, SessionError> + 'a;

impl FlowStore {
    /// A read-only store holding `records` (a loaded session) and their
    /// bodies from `bodies`, spilling into `spill_dir`; with the number of
    /// records and bodies left out. It keeps the live store's budgets: a
    /// record over a text or header cap, a repeated id, one beyond
    /// `max_flows` or `max_meta` is skipped; a body is kept in memory
    /// within `mem_body` and `mem_total`, else spilled within `max_body`,
    /// `max_spill_total` and the free-space floor (one file open at a
    /// time), else cut and counted. Flows are numbered anew (the file's ids
    /// only name its bodies). A body's sha256 is computed here, never taken
    /// from the file. Blocking.
    pub(crate) fn import_read_only(
        records: Vec<FlowRecord>,
        bodies: &mut BodySource<'_>,
        spill_dir: PathBuf,
        limits: StoreLimits,
    ) -> Result<(FlowStore, usize), SessionError> {
        let store = FlowStore::build(spill_dir, limits, SpillConfig::default(), true);
        match store.import(records, bodies) {
            Ok(skipped) => Ok((store, skipped)),
            Err(e) => {
                store.shutdown(IMPORT_SHUTDOWN);
                Err(e)
            }
        }
    }

    fn import(
        &self,
        records: Vec<FlowRecord>,
        bodies: &mut BodySource<'_>,
    ) -> Result<usize, SessionError> {
        let inner = &self.inner;
        let limits = &inner.limits;
        let mut skipped = 0;
        let mut seen = HashSet::new();
        let mut kept = Vec::new();
        {
            let mut guard = inner.write();
            let st = &mut *guard;
            for rec in records {
                let file_id = rec.id.0;
                if !seen.insert(file_id)
                    || !record_fits(&rec, limits)
                    || st.flows.len() >= limits.max_flows.max(1)
                {
                    skipped += 1;
                    continue;
                }
                let id = st.next_id;
                let infos = (rec.req_body.clone(), rec.res_body.clone());
                let mut flow = flow_from_record(rec, id);
                flow.meta = flow.measure();
                // Room for the two hashes set once the bodies are in.
                if st.meta_used + flow.meta + 2 * SHA_HEX > limits.max_meta {
                    skipped += 1;
                    continue;
                }
                st.next_id += 1;
                st.meta_used += flow.meta;
                st.flows.insert(id, flow);
                st.touch(id);
                kept.push((id, file_id, infos));
            }
        }
        for (id, file_id, (req, res)) in kept {
            for (side, info) in [(Side::Request, &req), (Side::Response, &res)] {
                let mut body = ImportBody::new(inner, id, side);
                let present = bodies(file_id, side, &mut body)?;
                if body.finish(present, info) {
                    skipped += 1;
                }
            }
        }
        Ok(skipped)
    }
}

/// Whether a loaded record is within the caps the live store cuts to (a
/// saved flow always is; anything over them was not written by us).
pub(crate) fn record_fits(r: &FlowRecord, limits: &StoreLimits) -> bool {
    let short = |t: &Option<String>, max: usize| t.as_ref().is_none_or(|t| t.len() <= max);
    let headers_fit = |h: &[Header]| {
        h.len() <= limits.max_headers
            && h.iter()
                .map(|h| h.name.len().saturating_add(h.value.len()))
                .fold(0usize, usize::saturating_add)
                <= limits.max_header_bytes
    };
    let error_fits = match &r.state {
        FlowState::Error(e) => e.len() <= MAX_ERROR,
        _ => true,
    };
    let url = r
        .scheme
        .len()
        .saturating_add(3)
        .saturating_add(r.host.len())
        .saturating_add(r.path.len());
    let original_fits = |o: &Option<Original>| {
        o.as_ref().is_none_or(|o| {
            o.head.len() <= MAX_ORIGINAL_HEAD
                && o.body.as_ref().is_none_or(|b| b.len() <= MAX_EDIT_BODY)
        })
    };
    let trailers_fit = r.trailers.len() <= MAX_TRAILERS
        && r.trailers
            .iter()
            .map(|h| h.name.len().saturating_add(h.value.len()))
            .fold(0usize, usize::saturating_add)
            <= MAX_TRAILER_BYTES;
    let rules_fit = r.rules_applied.len() <= MAX_RULES
        && r.rules_applied.iter().all(|n| n.len() <= MAX_RULE_NAME);
    original_fits(&r.req_original)
        && original_fits(&r.res_original)
        && trailers_fit
        && rules_fit
        && r.scheme.len() <= MAX_SCHEME
        && r.method.len() <= MAX_METHOD
        && r.device.len() <= MAX_DEVICE
        && short(&r.package, MAX_PACKAGE)
        && url <= limits.max_url
        && short(&r.content_type, MAX_HEADER_TEXT)
        && short(&r.req_body.encoding, MAX_HEADER_TEXT)
        && short(&r.res_body.encoding, MAX_HEADER_TEXT)
        && error_fits
        && headers_fit(&r.req_headers)
        && headers_fit(&r.res_headers)
}

/// About the memory a loaded record will take in the store (to stop
/// collecting records once `max_meta` is reached); original bodies count
/// once they are in the record.
pub(crate) fn record_meta(r: &FlowRecord) -> usize {
    let text = |t: &Option<String>| t.as_ref().map_or(0, String::len);
    let error = match &r.state {
        FlowState::Error(e) => e.len(),
        _ => 0,
    };
    let headers = |h: &[Header]| {
        std::mem::size_of_val(h)
            + h.iter()
                .map(|h| h.name.len() + h.value.len())
                .sum::<usize>()
    };
    FLOW_OVERHEAD
        + r.device.len()
        + text(&r.package)
        + r.method.len()
        + r.scheme.len()
        + r.host.len()
        + r.path.len()
        + text(&r.content_type)
        + error
        + headers(&r.req_headers)
        + headers(&r.res_headers)
        + text(&r.req_body.encoding)
        + text(&r.res_body.encoding)
        + 2 * SHA_HEX
        + original_len(r.req_original.as_ref())
        + original_len(r.res_original.as_ref())
        + r.rules_applied.len() * std::mem::size_of::<String>()
        + r.rules_applied.iter().map(String::len).sum::<usize>()
        + headers(&r.trailers)
}

/// [`original_meta`] by length (a loaded original is stored without spare
/// capacity).
fn original_len(original: Option<&Original>) -> usize {
    original.map_or(0, |o| {
        std::mem::size_of::<Original>() + o.head.len() + o.body.as_ref().map_or(0, Vec::len)
    })
}

/// A loaded record as a stored flow (bodies empty until imported), without
/// spare capacity. The record already fits the caps.
fn flow_from_record(r: FlowRecord, id: u64) -> Flow {
    let tight = |h: Vec<Header>| -> Vec<Header> {
        let mut h: Vec<Header> = h
            .into_iter()
            .map(|mut h| {
                h.name.shrink_to_fit();
                h.value.shrink_to_fit();
                h
            })
            .collect();
        h.shrink_to_fit();
        h
    };
    let text = |t: Option<String>| t.map(|t| cut(t, MAX_HEADER_TEXT));
    let state = match r.state {
        FlowState::Error(e) => FlowState::Error(cut(e, MAX_ERROR)),
        other => other,
    };
    // The session reader kept these within the caps; cut again all the same.
    let mut ws: Vec<WsMessage> = Vec::new();
    let mut ws_data = 0usize;
    for mut m in r.ws {
        m.data.truncate(MAX_WS_MESSAGE_KEPT);
        m.data.shrink_to_fit();
        if ws.len() >= MAX_WS_MESSAGES || ws_data + m.data.len() > MAX_WS_KEPT {
            break;
        }
        ws_data += m.data.len();
        ws.push(m);
    }
    ws.shrink_to_fit();
    let ws_total = r.ws_messages.max(ws.len() as u64);
    Flow {
        summary: FlowSummary {
            id: FlowId(id),
            seq: 0,
            conn: r.conn,
            started: r.started,
            device: cut(r.device, MAX_DEVICE),
            package: r.package.map(|p| cut(p, MAX_PACKAGE)),
            app_source: r.app_source,
            method: cut(r.method, MAX_METHOD),
            scheme: cut(r.scheme, MAX_SCHEME),
            host: cut(r.host, usize::MAX),
            path: cut(r.path, usize::MAX),
            status: r.status,
            content_type: text(r.content_type),
            req_size: r.req_size,
            res_size: r.res_size,
            duration_ms: r.duration_ms,
            state,
            transport: r.transport,
            protocol: r.protocol,
            origin: r.origin,
            req_edit: r.req_edit,
            res_edit: r.res_edit,
            ws_messages: u32::try_from(ws_total).unwrap_or(u32::MAX),
        },
        ws,
        ws_total,
        ws_data,
        req_original: r.req_original.map(kept_original),
        res_original: r.res_original.map(kept_original),
        rules_applied: {
            let mut names: Vec<String> = r
                .rules_applied
                .into_iter()
                .take(MAX_RULES)
                .map(|n| cut(n, MAX_RULE_NAME))
                .collect();
            names.shrink_to_fit();
            names
        },
        req_hold: r.req_hold,
        res_hold: r.res_hold,
        trailers: tight(r.trailers),
        req_headers: tight(r.req_headers),
        res_headers: tight(r.res_headers),
        headers_truncated: r.headers_truncated,
        req: BodyState {
            encoding: text(r.req_body.encoding),
            ..BodyState::default()
        },
        res: BodyState {
            encoding: text(r.res_body.encoding),
            ..BodyState::default()
        },
        meta: 0,
    }
}

/// One body of a flow being loaded. It stays in memory while it fits
/// `mem_body` and `mem_total`, else moves to its own spill file (written
/// here, not by the spill thread) within `max_spill_total` and the
/// free-space floor; at most `max_body` is kept. Past a cap the rest is
/// counted and dropped (`cut`); `write` never fails, so the reader goes on
/// and its own caps still apply.
pub(crate) struct ImportBody<'a> {
    inner: &'a Inner,
    id: u64,
    side: Side,
    mem: Vec<u8>,
    file: Option<std::fs::File>,
    /// Bytes kept (memory or file).
    len: u64,
    cut: bool,
    since_check: u64,
    hasher: digest::Context,
}

impl<'a> ImportBody<'a> {
    fn new(inner: &'a Inner, id: u64, side: Side) -> ImportBody<'a> {
        ImportBody {
            inner,
            id,
            side,
            mem: Vec::new(),
            file: None,
            len: 0,
            cut: false,
            since_check: 0,
            hasher: digest::Context::new(&digest::SHA256),
        }
    }

    fn store(&mut self, buf: &[u8]) {
        if self.cut || buf.is_empty() {
            return;
        }
        let limits = &self.inner.limits;
        let room = limits.max_body.saturating_sub(self.len);
        let mut take = usize::try_from(room).map_or(buf.len(), |r| r.min(buf.len()));
        if take < buf.len() {
            self.cut = true;
        }
        if take == 0 {
            return;
        }
        let (mem_used, spill_used) = {
            let st = self.inner.read();
            (st.mem_used, st.spill_used)
        };
        if self.file.is_none() {
            let need = self.mem.len() + take;
            if need <= limits.mem_body && mem_used + need <= limits.mem_total {
                self.mem.extend_from_slice(&buf[..take]);
                self.hasher.update(&buf[..take]);
                self.len += take as u64;
                return;
            }
            if !self.open_file(spill_used) {
                self.cut = true;
                return;
            }
        }
        let left = limits
            .max_spill_total
            .saturating_sub(spill_used.saturating_add(self.len));
        if take as u64 > left {
            // `left` is below `take`, so it fits a usize.
            take = usize::try_from(left).unwrap_or(0);
            self.cut = true;
        }
        if take == 0 {
            return;
        }
        self.since_check += take as u64;
        if self.since_check >= CHECK_EVERY {
            self.since_check = 0;
            if self.inner.spill.disk_low_throttled() {
                self.cut = true;
                return;
            }
        }
        let part = &buf[..take];
        let Some(file) = self.file.as_mut() else {
            self.cut = true;
            return;
        };
        match file.write_all(part) {
            Ok(()) => {
                self.hasher.update(part);
                self.len += take as u64;
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not write a loaded body's spill file");
                // Whatever part of the chunk got out is not kept.
                let _ = file.set_len(self.len);
                self.cut = true;
            }
        }
    }

    /// Moves the in-memory part into a new spill file when the disk budget
    /// and the free-space floor allow it.
    fn open_file(&mut self, spill_used: u64) -> bool {
        let inner = self.inner;
        if !inner.spill.usable()
            || spill_used.saturating_add(self.len) >= inner.limits.max_spill_total
            || inner.spill.disk_low_throttled()
        {
            return false;
        }
        let path = inner.spill.path(SpillKey::raw(self.id, self.side));
        let mut file = match aemu_platform::create_private_file(&path) {
            Ok(file) => file,
            Err(e) => {
                tracing::warn!(error = %e, "could not create a loaded body's spill file");
                return false;
            }
        };
        if let Err(e) = file.write_all(&self.mem) {
            tracing::warn!(error = %e, "could not write a loaded body's spill file");
            drop(file);
            remove_file_quietly(&path);
            return false;
        }
        self.mem = Vec::new();
        self.file = Some(file);
        true
    }

    /// Puts the body into its flow; whether it was cut here (the file held
    /// more than the store keeps). `info` is what the file says about it.
    fn finish(mut self, present: bool, info: &BodyInfo) -> bool {
        let sha = (present || info.sha256.is_some()).then(|| hex::encode(self.hasher.finish()));
        let file = self.file.take();
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&self.id) else {
            return self.cut;
        };
        let body = flow.body_mut(self.side);
        if let Some(file) = file {
            drop(file);
            body.spilled = true;
            st.spill_used += self.len;
        } else {
            let mut mem = std::mem::take(&mut self.mem);
            mem.shrink_to_fit();
            st.mem_used += mem.capacity();
            body.mem = mem;
        }
        body.len = self.len;
        body.truncated = info.truncated || self.cut || self.len < info.len;
        body.sha256 = sha;
        st.remeasure(self.id);
        self.cut
    }
}

impl Write for ImportBody<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.store(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Forgets the oldest remembered connection package.
fn pop_conn(st: &mut State) {
    if let Some(old) = st.conn_order.pop_front()
        && let Some((pkg, _)) = st.conn_packages.remove(&old)
    {
        st.meta_used = st
            .meta_used
            .saturating_sub(conn_meta(old.0.capacity(), pkg.capacity()));
    }
}

/// Keeps headers in order until `max_headers` or `max_header_bytes` (names
/// plus values) would be passed; says whether any were left out. What is
/// kept holds no spare capacity.
fn cap_headers(headers: Vec<Header>, limits: &StoreLimits) -> (Vec<Header>, bool) {
    cap_list(headers, limits.max_headers, limits.max_header_bytes)
}

/// [`cap_headers`] with the caps given.
fn cap_list(headers: Vec<Header>, max_count: usize, max_bytes: usize) -> (Vec<Header>, bool) {
    let mut kept = Vec::with_capacity(headers.len().min(max_count));
    let mut bytes = 0usize;
    let total = headers.len();
    for mut header in headers {
        let size = header.name.len() + header.value.len();
        if kept.len() >= max_count || bytes + size > max_bytes {
            break;
        }
        bytes += size;
        header.name.shrink_to_fit();
        header.value.shrink_to_fit();
        kept.push(header);
    }
    kept.shrink_to_fit();
    let truncated = kept.len() < total;
    (kept, truncated)
}

/// The first header of that name (any case) as cut, lossy text; only the
/// first bytes of the value are converted.
fn header_text(headers: &[Header], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| {
            let head = &h.value[..h.value.len().min(MAX_HEADER_TEXT)];
            cut(
                String::from_utf8_lossy(head).trim().to_string(),
                MAX_HEADER_TEXT,
            )
        })
}

/// `text` cut to at most `max` bytes on a char boundary, without spare
/// capacity (a cut string must not keep the memory of the original).
fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        return text[..end].to_string();
    }
    text.shrink_to_fit();
    text
}

fn remove_file_quietly(path: &Path) {
    if let Err(e) = std::fs::remove_file(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(error = %e, "could not remove a decoded body copy");
    }
}

/// Copies at most `max` bytes into a new private file; says whether the
/// reader had more. A file it created is removed again on failure; a name
/// it could not claim is left alone.
fn write_capped(
    path: &Path,
    reader: impl Read,
    max: u64,
) -> io::Result<(std::fs::File, u64, bool)> {
    let mut file = aemu_platform::create_private_file(path)?;
    match copy_capped(&mut file, reader, max) {
        Ok((len, more)) => Ok((file, len, more)),
        Err(e) => {
            drop(file);
            remove_file_quietly(path);
            Err(e)
        }
    }
}

fn copy_capped(file: &mut std::fs::File, reader: impl Read, max: u64) -> io::Result<(u64, bool)> {
    let mut limited = reader.take(max);
    let len = io::copy(&mut limited, file)?;
    if len < max {
        return Ok((len, false));
    }
    let mut rest = limited.into_inner();
    let mut probe = [0u8; 1];
    let more = loop {
        match rest.read(&mut probe) {
            Ok(0) => break false,
            Ok(_) => break true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // Something follows that can't be read: still a cut.
            Err(_) => break true,
        }
    };
    Ok((len, more))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{EditMark, HoldOutcome, Origin, Original, Protocol, Transport};
    use crate::raw::{MAX_EDIT_BODY, ResponseHead, render_request_head, render_response_head};
    use std::path::Path;
    use std::time::{Duration, Instant};
    use time::OffsetDateTime;

    const DEVICE: &str = "emulator-5554";

    fn new_flow(conn: u64) -> NewFlow {
        NewFlow {
            started: OffsetDateTime::now_utc(),
            device: DEVICE.into(),
            conn,
            method: "GET".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            path: "/".into(),
            protocol: Some(Protocol::Http1),
            transport: Transport::Tcp,
            origin: Origin::Device,
        }
    }

    /// Small caps so the boundaries are cheap to reach.
    fn small() -> StoreLimits {
        StoreLimits {
            mem_body: 1024,
            mem_total: 4096,
            max_body: 8192,
            ..StoreLimits::default()
        }
    }

    fn spill_dir(tmp: &tempfile::TempDir) -> PathBuf {
        tmp.path().join("flows-run")
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    fn write_all(store: &FlowStore, id: FlowId, side: Side, bytes: &[u8], chunk: usize) {
        let mut sink = store.body_sink(id, side);
        for part in bytes.chunks(chunk) {
            sink.write(part);
        }
        sink.close();
    }

    fn header(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref())
    }

    #[test]
    fn store_drops_oldest_beyond_50000() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), StoreLimits::default());
        let first = store.begin(new_flow(1), vec![]);
        write_all(
            &store,
            first,
            Side::Response,
            &pattern(300 * 1024),
            16 * 1024,
        );
        store.sync();
        assert_eq!(files(&dir), vec![format!("{}-res", first.0)]);

        for _ in 0..50_004 {
            store.begin(new_flow(2), vec![]);
        }
        assert_eq!(store.dropped(), 5);
        assert!(store.detail(first).is_none());
        let mut rows = vec![];
        let mut seq = 0;
        let pull = loop {
            let pull = store.summaries_since(seq, usize::MAX);
            if pull.rows.is_empty() {
                break pull;
            }
            seq = pull.next_seq;
            rows.extend(pull.rows);
        };
        assert_eq!(rows.len(), 50_000);
        assert_eq!(pull.oldest_id, FlowId(first.0 + 5));
        assert!(rows.iter().all(|r| r.id >= pull.oldest_id));
        store.sync();
        assert!(
            files(&dir).is_empty(),
            "the dropped flow's spill file is gone"
        );
    }

    #[test]
    fn small_body_stays_in_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), StoreLimits::default());
        let id = store.begin(new_flow(1), vec![]);
        write_all(&store, id, Side::Request, b"hello body", 4);
        store.sync();
        assert!(files(&dir).is_empty());
        let d = store.detail(id).unwrap();
        assert_eq!(d.req_body.len, 10);
        assert!(!d.req_body.truncated);
        assert_eq!(d.summary.req_size, 10);
        assert_eq!(
            store
                .body(id, Side::Request, BodyForm::Raw, 0, 1024)
                .unwrap(),
            b"hello body"
        );
        assert_eq!(store.mem_used(), 16, "capacity: 4, 8, then 16");
    }

    #[test]
    fn body_spills_then_cuts_at_64_mib() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), small());
        let id = store.begin(new_flow(1), vec![]);
        let bytes = pattern(20 * 1024);
        write_all(&store, id, Side::Response, &bytes, 1000);
        store.sync();

        let name = format!("{}-res", id.0);
        assert_eq!(files(&dir), vec![name.clone()]);
        let meta = std::fs::metadata(dir.join(&name)).unwrap();
        assert_eq!(meta.len(), 8192);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        let d = store.detail(id).unwrap();
        assert_eq!(d.res_body.len, 8192);
        assert!(d.res_body.truncated);
        assert_eq!(d.summary.res_size, 20 * 1024, "every byte seen is counted");
        assert_eq!(
            store
                .body(id, Side::Response, BodyForm::Raw, 0, 1 << 20)
                .unwrap(),
            bytes[..8192]
        );
        assert_eq!(store.mem_used(), 0, "a spilled body leaves memory");
    }

    #[test]
    fn default_body_cut_is_64_mib() {
        assert_eq!(StoreLimits::default().max_body, 64 * 1024 * 1024);
    }

    #[test]
    fn memory_total_is_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), small());
        let mut ids = vec![];
        for conn in 0..10 {
            let id = store.begin(new_flow(conn), vec![]);
            write_all(&store, id, Side::Response, &pattern(1000), 1000);
            ids.push(id);
            assert!(store.mem_used() <= 4096);
        }
        store.sync();
        let expected: Vec<String> = {
            let mut v: Vec<String> = ids[4..].iter().map(|id| format!("{}-res", id.0)).collect();
            v.sort();
            v
        };
        assert_eq!(files(&dir), expected, "the first four fit, the rest spill");
        assert_eq!(store.mem_used(), 4000);
        for id in &ids {
            assert_eq!(
                store
                    .body(*id, Side::Response, BodyForm::Raw, 0, 4096)
                    .unwrap(),
                pattern(1000)
            );
        }
    }

    #[test]
    fn body_pages_by_offset() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), small());
        let bytes = pattern(3000);
        let spilled = store.begin(new_flow(1), vec![]);
        write_all(&store, spilled, Side::Response, &bytes, 500);
        let small_one = store.begin(new_flow(1), vec![]);
        write_all(&store, small_one, Side::Response, &bytes[..900], 500);
        store.sync();

        for (id, want) in [(spilled, &bytes[..]), (small_one, &bytes[..900])] {
            let mut got = vec![];
            let mut offset = 0u64;
            loop {
                let page = store
                    .body(id, Side::Response, BodyForm::Raw, offset, 1024)
                    .unwrap();
                if page.is_empty() {
                    break;
                }
                assert!(page.len() <= 1024);
                offset += page.len() as u64;
                got.extend(page);
            }
            assert_eq!(got, want);
            assert_eq!(
                store.body(id, Side::Response, BodyForm::Raw, 1 << 40, 10),
                Some(vec![])
            );
        }
        assert!(
            store
                .body(FlowId(999), Side::Response, BodyForm::Raw, 0, 1)
                .is_none()
        );
        assert!(
            store
                .body(spilled, Side::Response, BodyForm::Decoded, 0, 1)
                .is_none(),
            "no decoded copy yet"
        );
    }

    #[test]
    fn decoded_copy_is_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), small());
        let id = store.begin(new_flow(1), vec![header("Content-Encoding", "gzip")]);
        store.respond(id, 200, vec![header("content-encoding", "gzip")]);
        write_all(&store, id, Side::Response, b"compressed", 10);

        store
            .store_decoded(id, Side::Response, &pattern(16 * 1024)[..])
            .unwrap();
        let d = store.detail(id).unwrap();
        assert_eq!(d.res_body.decoded, Some((8192, true)));
        assert_eq!(d.res_body.encoding.as_deref(), Some("gzip"));
        assert_eq!(d.req_body.encoding.as_deref(), Some("gzip"));
        assert_eq!(
            store
                .body(id, Side::Response, BodyForm::Decoded, 0, 1 << 20)
                .unwrap(),
            pattern(16 * 1024)[..8192]
        );

        // An endless stream (a compression bomb) stops at the cap.
        store
            .store_decoded(id, Side::Request, std::io::repeat(7))
            .unwrap();
        assert_eq!(
            store.detail(id).unwrap().req_body.decoded,
            Some((8192, true))
        );

        // A second decode replaces the first.
        store
            .store_decoded(id, Side::Response, &b"short"[..])
            .unwrap();
        assert_eq!(store.detail(id).unwrap().res_body.decoded, Some((5, false)));
        assert_eq!(
            store
                .body(id, Side::Response, BodyForm::Decoded, 0, 100)
                .unwrap(),
            b"short"
        );

        assert!(matches!(
            store.store_decoded(FlowId(999), Side::Response, &b"x"[..]),
            Err(StoreError::UnknownFlow)
        ));
        assert!(!files(&dir).contains(&"999-res-decoded".to_string()));
    }

    #[test]
    fn sha256_is_of_the_stored_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), small());
        let bytes = pattern(20 * 1024);
        let cut = store.begin(new_flow(1), vec![]);
        write_all(&store, cut, Side::Response, &bytes, 777);
        let whole = store.begin(new_flow(1), vec![]);
        write_all(&store, whole, Side::Request, &bytes[..500], 100);

        let d = store.detail(cut).unwrap();
        assert_eq!(d.res_body.sha256, Some(sha256_hex(&bytes[..8192])));
        let d = store.detail(whole).unwrap();
        assert_eq!(d.req_body.sha256, Some(sha256_hex(&bytes[..500])));
        assert_eq!(d.res_body.sha256, None, "no response body yet");
    }

    #[test]
    fn headers_are_capped() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let many: Vec<Header> = (0..300).map(|i| header(&format!("x-h{i}"), "v")).collect();
        let id = store.begin(new_flow(1), many.clone());
        let d = store.detail(id).unwrap();
        assert_eq!(d.req_headers.len(), 200);
        assert_eq!(d.req_headers[..], many[..200]);
        assert!(d.headers_truncated);

        let ok = store.begin(new_flow(1), vec![header("a", "b")]);
        assert!(!store.detail(ok).unwrap().headers_truncated);
        let huge = Header {
            name: "x-big".into(),
            value: vec![b'a'; 70 * 1024],
        };
        store.respond(ok, 200, vec![header("content-type", "text/plain"), huge]);
        let d = store.detail(ok).unwrap();
        assert_eq!(d.res_headers.len(), 1, "64 KiB per side");
        assert!(d.headers_truncated);
        assert_eq!(d.summary.content_type.as_deref(), Some("text/plain"));
        assert_eq!(d.summary.status, Some(200));
    }

    #[test]
    fn long_url_is_cut() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let mut flow = new_flow(1);
        flow.path = format!("/{}", "é".repeat(512 * 1024));
        let id = store.begin(flow, vec![]);
        let s = store.detail(id).unwrap().summary;
        let url_len = s.scheme.len() + 3 + s.host.len() + s.path.len();
        assert!(url_len <= 16 * 1024, "{url_len}");
        assert!(s.path.len() > 16_000);

        let mut flow = new_flow(1);
        flow.host = "h".repeat(1 << 20);
        let id = store.begin(flow, vec![]);
        let s = store.detail(id).unwrap().summary;
        assert!(s.scheme.len() + 3 + s.host.len() + s.path.len() <= 16 * 1024);
    }

    #[test]
    fn summaries_since_returns_changes_once() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let a = store.begin(new_flow(1), vec![]);
        let b = store.begin(new_flow(1), vec![]);
        let pull = store.summaries_since(0, 100);
        assert_eq!(
            pull.rows.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![a, b]
        );
        let again = store.summaries_since(pull.next_seq, 100);
        assert!(again.rows.is_empty());
        assert_eq!(again.next_seq, pull.next_seq);

        store.respond(a, 404, vec![]);
        store.finish(a, FlowState::Complete);
        let changed = store.summaries_since(pull.next_seq, 100);
        assert_eq!(changed.rows.len(), 1, "one row per changed flow");
        assert_eq!(changed.rows[0].id, a);
        assert_eq!(changed.rows[0].status, Some(404));
        assert_eq!(changed.rows[0].state, FlowState::Complete);
        assert!(changed.rows[0].duration_ms.is_some());
        assert!(store.summaries_since(changed.next_seq, 100).rows.is_empty());

        // Paging: at most `max` rows, the rest on the next call.
        let first = store.summaries_since(0, 1);
        assert_eq!(first.rows.len(), 1);
        let rest = store.summaries_since(first.next_seq, 100);
        assert_eq!(rest.rows.len(), 1);
        assert_ne!(first.rows[0].id, rest.rows[0].id);
        assert_eq!(rest.epoch, first.epoch);
        assert_eq!(rest.oldest_id, a);
    }

    #[test]
    fn package_set_for_a_conn_applies_to_later_flows() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let early = store.begin(new_flow(7), vec![]);
        let other = store.begin(new_flow(8), vec![]);
        let seq = store.summaries_since(0, 100).next_seq;

        store.set_package_for_conn(DEVICE, 7, "com.example.app".into());
        let changed = store.summaries_since(seq, 100);
        assert_eq!(changed.rows.len(), 1);
        assert_eq!(changed.rows[0].id, early);
        assert_eq!(
            store.detail(early).unwrap().summary.package.as_deref(),
            Some("com.example.app")
        );
        assert_eq!(store.detail(other).unwrap().summary.package, None);

        let later = store.begin(new_flow(7), vec![]);
        assert_eq!(
            store.detail(later).unwrap().summary.package.as_deref(),
            Some("com.example.app")
        );
        let mut elsewhere = new_flow(7);
        elsewhere.device = "emulator-5556".into();
        let elsewhere = store.begin(elsewhere, vec![]);
        assert_eq!(store.detail(elsewhere).unwrap().summary.package, None);
    }

    #[test]
    fn clear_bumps_epoch_and_removes_spill_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), small());
        let id = store.begin(new_flow(1), vec![]);
        write_all(&store, id, Side::Response, &pattern(4000), 1000);
        store
            .store_decoded(id, Side::Response, &pattern(3000)[..])
            .unwrap();
        store.sync();
        assert_eq!(files(&dir).len(), 2);
        let before = store.summaries_since(0, 100);

        store.clear();
        store.sync();
        assert!(files(&dir).is_empty());
        assert!(dir.is_dir(), "the folder stays for new flows");
        assert!(store.detail(id).is_none());
        assert_eq!(store.mem_used(), 0);
        let after = store.summaries_since(0, 100);
        assert_ne!(after.epoch, before.epoch);
        assert!(after.rows.is_empty());
        assert!(after.oldest_id > id);

        let next = store.begin(new_flow(1), vec![]);
        assert!(next > id, "ids are never reused");
        write_all(&store, next, Side::Response, &pattern(4000), 1000);
        store.sync();
        assert_eq!(files(&dir), vec![format!("{}-res", next.0)]);
    }

    #[test]
    fn dropping_the_store_removes_the_spill_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), small());
        let id = store.begin(new_flow(1), vec![]);
        write_all(&store, id, Side::Response, &pattern(4000), 1000);
        store.sync();
        assert!(dir.is_dir());
        drop(store);
        let deadline = Instant::now() + Duration::from_secs(5);
        while dir.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn spill_dir_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _store = FlowStore::new(dir.clone(), StoreLimits::default());
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn sink_write_does_not_block_when_the_writer_is_slow() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SpillConfig {
            queue_msgs: 4,
            delay: Duration::from_millis(200),
            ..SpillConfig::default()
        };
        let limits = StoreLimits {
            max_body: 64 * 1024 * 1024,
            ..small()
        };
        let store = FlowStore::with_spill(spill_dir(&tmp), limits, cfg);
        let id = store.begin(new_flow(1), vec![]);
        let mut sink = store.body_sink(id, Side::Response);
        let chunk = pattern(4096);
        let start = Instant::now();
        for _ in 0..100 {
            sink.write(&chunk);
        }
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_millis(150), "{elapsed:?}");
        sink.close();
        let d = store.detail(id).unwrap();
        assert!(d.res_body.truncated, "overflow is counted as a cut");
        assert!(d.res_body.len < 100 * 4096);
        assert_eq!(d.summary.res_size, 100 * 4096);
    }

    #[test]
    fn a_second_sink_for_a_side_stores_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let id = store.begin(new_flow(1), vec![]);
        write_all(&store, id, Side::Request, b"one", 3);
        write_all(&store, id, Side::Request, b"two", 3);
        assert_eq!(
            store
                .body(id, Side::Request, BodyForm::Raw, 0, 100)
                .unwrap(),
            b"one"
        );
        // A sink for a dropped flow is inert too.
        let mut sink = store.body_sink(FlowId(999), Side::Request);
        sink.write(b"x");
        sink.close();
    }

    #[test]
    fn debug_output_holds_no_traffic_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let id = store.begin(new_flow(1), vec![header("Cookie", "session=SECRETVALUE")]);
        write_all(&store, id, Side::Request, b"BODYSECRET", 10);
        let text = format!(
            "{store:?} {:?} {:?}",
            store.detail(id).unwrap(),
            store.body_sink(id, Side::Response)
        );
        assert!(!text.contains("SECRETVALUE"));
        assert!(!text.contains("BODYSECRET"));
        assert!(!store.read_only());
    }

    fn spill_store(dir: PathBuf, limits: StoreLimits, cfg: SpillConfig) -> FlowStore {
        FlowStore::with_spill(dir, limits, cfg)
    }

    fn no_disk(_: &Path) -> std::io::Result<u64> {
        Ok(0)
    }

    fn broken_disk(_: &Path) -> std::io::Result<u64> {
        Err(std::io::Error::other("statfs failed"))
    }

    #[test]
    fn cut_texts_release_their_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_header_bytes: 8 << 20,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let big = "x".repeat(1 << 20);
        let mut flow = new_flow(1);
        flow.path = big.clone();
        flow.host = big.clone();
        flow.method = big.clone();
        flow.scheme = big.clone();
        let id = store.begin(flow, vec![header("Content-Encoding", &big)]);
        store.respond(
            id,
            200,
            vec![
                header("Content-Type", &big),
                header("Content-Encoding", &big),
            ],
        );
        store.finish(id, FlowState::Error(big.clone()));
        store.set_package_for_conn(&big, 1, big.clone());
        let st = store.inner.read();
        let f = &st.flows[&id.0];
        let s = &f.summary;
        assert!(s.path.capacity() <= 16 * 1024);
        assert!(s.host.capacity() <= 16 * 1024);
        assert!(s.method.capacity() <= MAX_METHOD);
        assert!(s.scheme.capacity() <= MAX_SCHEME);
        assert!(s.content_type.as_ref().unwrap().capacity() <= MAX_HEADER_TEXT);
        assert!(f.req.encoding.as_ref().unwrap().capacity() <= MAX_HEADER_TEXT);
        assert!(f.res.encoding.as_ref().unwrap().capacity() <= MAX_HEADER_TEXT);
        match &s.state {
            FlowState::Error(text) => assert!(text.capacity() <= MAX_ERROR),
            other => panic!("{other:?}"),
        }
        assert!(!st.conn_packages.is_empty());
        assert!(
            st.conn_packages
                .values()
                .all(|(p, _)| p.capacity() <= MAX_PACKAGE)
        );
        assert!(
            st.conn_packages
                .keys()
                .all(|(d, _)| d.capacity() <= MAX_DEVICE)
        );

        // A long device name is cut the same way in rows and package keys.
        drop(st);
        let mut flow = new_flow(5);
        flow.device = big.clone();
        let later = store.begin(flow, vec![]);
        let st = store.inner.read();
        assert!(st.flows[&later.0].summary.device.capacity() <= MAX_DEVICE);
        assert!(st.flows[&later.0].summary.package.is_none());
        drop(st);
        store.set_package_for_conn(&big, 5, "com.example".into());
        assert_eq!(
            store.detail(later).unwrap().summary.package.as_deref(),
            Some("com.example")
        );
    }

    #[test]
    fn metadata_budget_evicts_oldest() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_meta: 200 * 1024,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let value = "v".repeat(60 * 1024);
        let mut ids = vec![];
        for conn in 0..10 {
            ids.push(store.begin(new_flow(conn), vec![header("x-big", &value)]));
            assert!(store.meta_used() <= 200 * 1024, "{}", store.meta_used());
        }
        assert!(store.dropped() >= 6, "{}", store.dropped());
        assert!(store.detail(ids[0]).is_none());
        assert!(store.detail(ids[9]).is_some());
        let oldest = store.summaries_since(0, 10).oldest_id;
        assert!(oldest > ids[0]);
        store.clear();
        assert_eq!(store.meta_used(), 0);
    }

    #[test]
    fn respond_growth_counts_against_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_meta: 200 * 1024,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let value = "v".repeat(60 * 1024);
        let ids: Vec<FlowId> = (0..4).map(|c| store.begin(new_flow(c), vec![])).collect();
        let small_meta = store.meta_used();
        // A 1xx and then the final response: only the latest headers count.
        store.respond(ids[3], 100, vec![header("x-big", &value)]);
        store.respond(ids[3], 200, vec![header("x-big", &value)]);
        assert!(store.meta_used() < small_meta + 2 * 60 * 1024);
        assert!(store.meta_used() > small_meta + 60 * 1024);
        for id in &ids {
            store.respond(*id, 200, vec![header("x-big", &value)]);
            assert!(store.meta_used() <= 200 * 1024);
        }
        assert!(store.dropped() >= 1);
        assert!(store.detail(ids[0]).is_none(), "the oldest went");
        assert!(
            store.detail(ids[3]).is_some(),
            "the flow being updated stays"
        );

        // A flow alone over the budget has its headers cut further.
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_meta: 32 * 1024,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let id = store.begin(new_flow(1), vec![]);
        let many: Vec<Header> = (0..50)
            .map(|i| header(&format!("x-{i}"), &"v".repeat(1000)))
            .collect();
        store.respond(id, 200, many);
        let d = store.detail(id).unwrap();
        assert!(d.headers_truncated);
        assert!(d.res_headers.len() < 50);
        assert!(store.meta_used() <= 32 * 1024, "{}", store.meta_used());
        assert_eq!(store.dropped(), 0);
    }

    #[test]
    fn spill_disk_budget_evicts_oldest_then_cuts() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let limits = StoreLimits {
            max_spill_total: 20 * 1024,
            ..small()
        };
        let store = FlowStore::new(dir.clone(), limits);
        let ids: Vec<FlowId> = (0..3)
            .map(|c| {
                let id = store.begin(new_flow(c), vec![]);
                write_all(&store, id, Side::Response, &pattern(8192), 1024);
                id
            })
            .collect();
        assert!(store.spill_used() <= 20 * 1024);
        assert_eq!(store.dropped(), 1);
        assert!(store.detail(ids[0]).is_none());
        let d = store.detail(ids[2]).unwrap();
        assert_eq!(d.res_body.len, 8192);
        assert!(!d.res_body.truncated);
        store.sync();
        assert!(!files(&dir).contains(&format!("{}-res", ids[0].0)));

        // Alone over the budget: the body is cut where the budget ends.
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_spill_total: 4096,
            ..small()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let id = store.begin(new_flow(1), vec![]);
        write_all(&store, id, Side::Response, &pattern(8192), 1024);
        store.sync();
        let d = store.detail(id).unwrap();
        assert!(d.res_body.truncated);
        assert_eq!(d.res_body.len, 4096);
        assert_eq!(
            store.body(id, Side::Response, BodyForm::Raw, 0, 1 << 20),
            Some(pattern(4096))
        );
        // Decoded copies count too, cut at what is left of the budget.
        store.store_decoded(id, Side::Request, &b"abc"[..]).unwrap();
        assert_eq!(store.detail(id).unwrap().req_body.decoded, Some((0, true)));
        store.clear();
        assert_eq!(store.spill_used(), 0);
        let id = store.begin(new_flow(1), vec![]);
        store.store_decoded(id, Side::Request, &b"abc"[..]).unwrap();
        assert_eq!(store.spill_used(), 3);
    }

    #[test]
    fn low_disk_refuses_spills() {
        for free in [no_disk as fn(&Path) -> std::io::Result<u64>, broken_disk] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = spill_dir(&tmp);
            let cfg = SpillConfig {
                free,
                ..SpillConfig::default()
            };
            let store = spill_store(dir.clone(), small(), cfg);
            let id = store.begin(new_flow(1), vec![]);
            let mut sink = store.body_sink(id, Side::Response);
            sink.write(&pattern(512));
            sink.write(&pattern(1024));
            sink.close();
            store.sync();
            let d = store.detail(id).unwrap();
            assert!(d.res_body.truncated);
            assert_eq!(d.res_body.len, 512, "cut at the in-memory part");
            assert!(files(&dir).is_empty());
            assert!(matches!(
                store.store_decoded(id, Side::Response, &b"abc"[..]),
                Err(StoreError::Io(_))
            ));
        }
    }

    #[test]
    fn open_spill_files_are_capped_at_64() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            mem_body: 1024,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let mut sinks = vec![];
        for conn in 0..70 {
            let id = store.begin(new_flow(conn), vec![]);
            let mut sink = store.body_sink(id, Side::Response);
            sink.write(&pattern(512));
            sink.write(&pattern(1024));
            sinks.push((id, sink));
        }
        let lens: Vec<u64> = sinks
            .iter()
            .map(|(id, _)| store.detail(*id).unwrap().res_body.len)
            .collect();
        assert!(lens[..64].iter().all(|&l| l == 1536), "{lens:?}");
        assert!(lens[64..].iter().all(|&l| l == 512), "{lens:?}");
        assert!(store.detail(sinks[69].0).unwrap().res_body.truncated);
        // A closed sink frees a slot.
        let (_, first) = sinks.remove(0);
        first.close();
        let id = store.begin(new_flow(99), vec![]);
        write_all(&store, id, Side::Response, &pattern(1536), 512);
        assert_eq!(store.detail(id).unwrap().res_body.len, 1536);
    }

    #[test]
    fn decoded_copy_failure_removes_only_its_own_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), small());
        let id = store.begin(new_flow(1), vec![]);
        // Something else under the name: refused and left alone.
        let other = dir.join(format!("{}-res-decoded", id.0));
        std::fs::create_dir(&other).unwrap();
        assert!(matches!(
            store.store_decoded(id, Side::Response, &b"abc"[..]),
            Err(StoreError::Io(_))
        ));
        assert!(other.is_dir());

        // A reader that fails: our own partial file is removed.
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("corrupt stream"))
            }
        }
        assert!(store.store_decoded(id, Side::Request, Failing).is_err());
        assert!(!dir.join(format!("{}-req-decoded", id.0)).exists());
    }

    #[test]
    fn body_before_the_spill_file_exists_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SpillConfig {
            delay: Duration::from_millis(300),
            ..SpillConfig::default()
        };
        let store = spill_store(spill_dir(&tmp), small(), cfg);
        let id = store.begin(new_flow(1), vec![]);
        write_all(&store, id, Side::Response, &pattern(2048), 2048);
        assert_eq!(
            store.body(id, Side::Response, BodyForm::Raw, 0, 100),
            Some(vec![])
        );
    }

    #[test]
    fn summaries_since_caps_rows_at_2000() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        for c in 0..2500 {
            store.begin(new_flow(c), vec![]);
        }
        let pull = store.summaries_since(0, usize::MAX);
        assert_eq!(pull.rows.len(), 2000);
        assert_eq!(
            store.summaries_since(pull.next_seq, usize::MAX).rows.len(),
            500
        );
    }

    #[test]
    fn epochs_are_unique_across_stores() {
        let tmp = tempfile::tempdir().unwrap();
        let a = FlowStore::new(tmp.path().join("a"), StoreLimits::default());
        let b = FlowStore::new(tmp.path().join("b"), StoreLimits::default());
        let ea = a.summaries_since(0, 1).epoch;
        let eb = b.summaries_since(0, 1).epoch;
        assert_ne!(ea, eb);
        a.clear();
        let ea2 = a.summaries_since(0, 1).epoch;
        assert!(ea2 != ea && ea2 != eb);
    }

    #[test]
    fn memory_grows_geometrically_and_counts_capacity() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let id = store.begin(new_flow(1), vec![]);
        let mut sink = store.body_sink(id, Side::Response);
        for b in pattern(5) {
            sink.write(&[b]);
        }
        {
            let st = store.inner.read();
            assert_eq!(st.flows[&id.0].res.mem.capacity(), 8, "doubles");
            assert_eq!(st.mem_used, 8, "capacity is counted");
        }
        let start = Instant::now();
        for b in pattern(256 * 1024 - 5) {
            sink.write(&[b]);
        }
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        sink.close();
        let st = store.inner.read();
        let body = &st.flows[&id.0].res;
        assert_eq!(body.len, 256 * 1024);
        assert!(!body.spilled);
        assert!(body.mem.capacity() <= 256 * 1024);
        assert_eq!(st.mem_used, body.mem.capacity());
    }

    static FREE_RECHECK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn free_recheck(_: &Path) -> std::io::Result<u64> {
        Ok(FREE_RECHECK.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[test]
    fn spilling_resumes_when_disk_frees_up() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SpillConfig {
            free: free_recheck,
            recheck: Duration::ZERO,
            ..SpillConfig::default()
        };
        let store = spill_store(spill_dir(&tmp), small(), cfg);
        let low = store.begin(new_flow(1), vec![]);
        write_all(&store, low, Side::Response, &pattern(2048), 1024);
        assert_eq!(store.detail(low).unwrap().res_body.len, 1024);
        FREE_RECHECK.store(u64::MAX, std::sync::atomic::Ordering::SeqCst);
        let later = store.begin(new_flow(1), vec![]);
        write_all(&store, later, Side::Response, &pattern(2048), 1024);
        let d = store.detail(later).unwrap();
        assert_eq!(d.res_body.len, 2048);
        assert!(!d.res_body.truncated);
    }

    static FREE_DECODE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);

    fn free_decode(_: &Path) -> std::io::Result<u64> {
        Ok(FREE_DECODE.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[test]
    fn decoded_copy_checks_the_disk_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SpillConfig {
            free: free_decode,
            ..SpillConfig::default()
        };
        let store = spill_store(spill_dir(&tmp), small(), cfg);
        let id = store.begin(new_flow(1), vec![]);
        FREE_DECODE.store(0, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            store.store_decoded(id, Side::Response, &b"abc"[..]),
            Err(StoreError::Io(_))
        ));
    }

    static FREE_INTERVAL: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(u64::MAX);

    fn free_interval(_: &Path) -> std::io::Result<u64> {
        Ok(FREE_INTERVAL.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[test]
    fn writer_rechecks_free_space_every_16_mib() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = SpillConfig {
            free: free_interval,
            ..SpillConfig::default()
        };
        let limits = StoreLimits {
            max_body: 64 * 1024 * 1024,
            ..small()
        };
        let store = spill_store(spill_dir(&tmp), limits, cfg);
        let id = store.begin(new_flow(1), vec![]);
        let mut sink = store.body_sink(id, Side::Response);
        let chunk = pattern(1024 * 1024);
        sink.write(&chunk);
        store.sync();
        FREE_INTERVAL.store(0, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..19 {
            sink.write(&chunk);
            store.sync();
        }
        sink.close();
        let d = store.detail(id).unwrap();
        assert!(d.res_body.truncated);
        assert_eq!(d.res_body.len, crate::spill::CHECK_EVERY);
    }

    #[test]
    fn dropping_a_flow_with_an_open_spill_frees_its_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_flows: 2,
            max_open_spills: 1,
            ..small()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let a = store.begin(new_flow(1), vec![]);
        let mut held = store.body_sink(a, Side::Response);
        held.write(&pattern(2048));
        assert_eq!(store.detail(a).unwrap().res_body.len, 2048);
        store.begin(new_flow(2), vec![]);
        let c = store.begin(new_flow(3), vec![]);
        assert!(store.detail(a).is_none(), "the oldest went");
        write_all(&store, c, Side::Response, &pattern(2048), 2048);
        assert_eq!(store.detail(c).unwrap().res_body.len, 2048, "slot is free");
        held.write(&pattern(10));
        held.close();
        assert_eq!(store.inner.read().open_spills, 0);
    }

    #[test]
    fn package_memory_counts_against_the_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let before = store.meta_used();
        store.set_package_for_conn(DEVICE, 1, "com.a".into());
        let one = store.meta_used();
        assert!(
            one >= before + CONN_OVERHEAD + 2 * DEVICE.len() + 5,
            "{one}"
        );
        store.set_package_for_conn(DEVICE, 1, "com.abc".into());
        assert_eq!(store.meta_used(), one + 2);
        store.clear();
        assert_eq!(store.meta_used(), one + 2, "the remembered package stays");

        // Over the budget: flows go first, then the oldest packages.
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_meta: 4096,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let first = store.begin(new_flow(100), vec![]);
        for conn in 0..40 {
            store.set_package_for_conn(DEVICE, conn, "p".repeat(100));
            assert!(store.meta_used() <= 4096, "{}", store.meta_used());
        }
        assert!(store.detail(first).is_none());
        assert!(store.inner.read().conn_packages.len() < 40);
    }

    #[test]
    fn spill_budget_does_not_evict_in_vain() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_spill_total: 10 * 1024,
            max_body: 16 * 1024,
            ..small()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let a = store.begin(new_flow(1), vec![]);
        write_all(&store, a, Side::Response, &pattern(2048), 1024);
        let b = store.begin(new_flow(2), vec![]);
        write_all(&store, b, Side::Response, &pattern(12 * 1024), 4096);
        assert!(store.detail(a).is_some(), "evicting it would not make room");
        let d = store.detail(b).unwrap();
        assert!(d.res_body.truncated);
        assert_eq!(d.res_body.len, 8 * 1024);
        assert_eq!(store.dropped(), 0);
    }

    #[test]
    fn decoded_copy_reserves_its_real_size() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_spill_total: 10 * 1024,
            ..small()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let a = store.begin(new_flow(1), vec![]);
        write_all(&store, a, Side::Response, &pattern(8192), 1024);
        let b = store.begin(new_flow(2), vec![]);
        store.store_decoded(b, Side::Response, &b"abc"[..]).unwrap();
        assert!(store.detail(a).is_some());
        assert_eq!(store.detail(b).unwrap().res_body.decoded, Some((3, false)));
        assert_eq!(store.spill_used(), 8192 + 3);
        // Too big for what is left: older flows make room.
        store
            .store_decoded(b, Side::Request, &pattern(4096)[..])
            .unwrap();
        assert!(store.detail(a).is_none());
        assert_eq!(
            store.detail(b).unwrap().req_body.decoded,
            Some((4096, false))
        );
        assert_eq!(store.spill_used(), 4096 + 3);
    }

    #[test]
    fn meta_budget_does_not_evict_in_vain() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_meta: 32 * 1024,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let a = store.begin(new_flow(1), vec![]);
        let b = store.begin(new_flow(2), vec![]);
        let many: Vec<Header> = (0..50)
            .map(|i| header(&format!("x-{i}"), &"v".repeat(1000)))
            .collect();
        store.respond(b, 200, many);
        assert!(store.detail(a).is_some(), "evicting it would not make room");
        assert!(store.detail(b).unwrap().headers_truncated);
        assert!(store.meta_used() <= 32 * 1024);
        assert_eq!(store.dropped(), 0);
    }

    #[test]
    fn version_moves_with_rows_and_clear() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), small());
        let empty = store.version();
        let id = store.begin(new_flow(1), vec![]);
        let begun = store.version();
        assert_ne!(begun, empty);
        assert_eq!(store.version(), begun, "nothing changed");
        store.finish(id, FlowState::Complete);
        let finished = store.version();
        assert_ne!(finished, begun);
        store.clear();
        assert_ne!(store.version().0, finished.0, "a clear is a new epoch");
    }

    #[test]
    fn shutdown_removes_the_spill_folder_and_cuts_later_spills() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = spill_dir(&tmp);
        let store = FlowStore::new(dir.clone(), small());
        let id = store.begin(new_flow(1), vec![]);
        write_all(&store, id, Side::Response, &pattern(4000), 500);
        store.sync();
        assert!(!files(&dir).is_empty());
        assert!(
            store.shutdown(Duration::from_secs(5)),
            "writer done in time"
        );
        assert!(!dir.exists(), "folder removed before shutdown returns");
        // Later bodies stay in memory, cut at what fits there.
        let later = store.begin(new_flow(2), vec![]);
        write_all(&store, later, Side::Response, &pattern(4000), 500);
        store.finish(later, FlowState::Complete);
        let info = store.detail(later).unwrap().res_body;
        assert!(info.truncated, "{info:?}");
        assert!(!dir.exists());
        // A second shutdown has nothing left to wait for.
        assert!(store.shutdown(Duration::from_secs(1)));
    }

    fn edited_head(method: &str, target: &str, headers: Vec<Header>) -> RequestHead {
        RequestHead {
            method: method.into(),
            target: target.into(),
            headers,
        }
    }

    fn original(head: &str, body: Option<&[u8]>) -> Original {
        Original {
            body_changed: false,
            head: head.into(),
            body: body.map(<[u8]>::to_vec),
        }
    }

    #[test]
    fn edit_request_keeps_the_original_and_marks_it() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let sent = vec![header("accept", "*/*")];
        let id = store.begin(new_flow(1), sent.clone());
        let first = original(
            &render_request_head(&edited_head("GET", "/", sent)),
            Some(b"device body"),
        );
        let before = store.detail(id).unwrap().summary.seq;
        let edited = vec![header("x-new", "1"), header("content-encoding", "gzip")];
        store.edit_request(
            id,
            &edited_head("POST", "/edited?x=1", edited.clone()),
            EditMark {
                rules: false,
                hand: true,
            },
            Some(first.clone()),
            &[],
        );
        let d = store.detail(id).unwrap();
        assert!(d.summary.seq > before, "the row changed");
        assert_eq!(d.summary.method, "POST");
        assert_eq!(d.summary.path, "/edited?x=1");
        assert_eq!(d.summary.host, "example.com", "the host stays");
        assert_eq!(d.summary.scheme, "https", "the scheme stays");
        assert_eq!(d.req_headers, edited);
        assert_eq!(d.req_body.encoding.as_deref(), Some("gzip"));
        assert_eq!(d.req_original, Some(first.clone()));
        assert!(d.summary.req_edit.hand && !d.summary.req_edit.rules);
        assert!(d.summary.req_edit.is_edited());
        assert!(!d.summary.res_edit.is_edited());
        assert!(d.rules_applied.is_empty());

        // A second edit keeps what the device sent; the marks add up.
        store.edit_request(
            id,
            &edited_head("PUT", "/again", vec![]),
            EditMark {
                rules: true,
                hand: false,
            },
            Some(original("PUT /other HTTP/1.1\r\n\r\n", None)),
            &["strip-auth".to_string()],
        );
        let d = store.detail(id).unwrap();
        assert_eq!(d.summary.method, "PUT");
        assert_eq!(d.req_original, Some(first.clone()));
        assert_eq!(
            d.summary.req_edit,
            EditMark {
                rules: true,
                hand: true
            }
        );
        assert_eq!(d.rules_applied, vec!["strip-auth".to_string()]);
        // A later step that changed the body marks the kept original's body
        // as changed; a later one that didn't leaves the mark.
        for changed in [true, false] {
            store.edit_request(
                id,
                &edited_head("PUT", "/again", vec![]),
                EditMark::default(),
                Some(Original {
                    body_changed: changed,
                    ..original("PUT /other HTTP/1.1\r\n\r\n", None)
                }),
                &[],
            );
            let kept = store.detail(id).unwrap().req_original.unwrap();
            assert!(kept.body_changed);
            assert_eq!(kept.head, first.head);
        }
    }

    #[test]
    fn edit_response_replaces_status_and_headers() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let id = store.begin(new_flow(1), vec![]);
        let got = vec![header("content-type", "text/html")];
        store.respond(id, 200, got.clone());
        let first = original(
            &render_response_head(&ResponseHead {
                status: 200,
                reason: "OK".into(),
                headers: got,
            }),
            None,
        );
        let edited = vec![
            header("content-type", "application/json"),
            header("content-encoding", "br"),
        ];
        store.edit_response(
            id,
            &ResponseHead {
                status: 404,
                reason: "Not Found".into(),
                headers: edited.clone(),
            },
            EditMark {
                rules: true,
                hand: false,
            },
            Some(first.clone()),
            &["not-found".to_string()],
        );
        let d = store.detail(id).unwrap();
        assert_eq!(d.summary.status, Some(404));
        assert_eq!(d.summary.content_type.as_deref(), Some("application/json"));
        assert_eq!(d.res_body.encoding.as_deref(), Some("br"));
        assert_eq!(d.res_headers, edited);
        assert_eq!(d.res_original, Some(first));
        assert!(d.req_original.is_none());
        assert!(d.summary.res_edit.rules && !d.summary.res_edit.hand);
        assert!(!d.summary.req_edit.is_edited());
        assert_eq!(d.rules_applied, vec!["not-found".to_string()]);

        // Holds and trailers are recorded too; rule names are capped at 16.
        store.set_hold(id, Side::Request, HoldOutcome::Forwarded);
        store.set_hold(id, Side::Response, HoldOutcome::Dropped);
        store.set_trailers(id, vec![header("grpc-status", "0")]);
        let names: Vec<String> = (0..40).map(|i| format!("rule-{i}")).collect();
        store.edit_response(
            id,
            &ResponseHead {
                status: 404,
                reason: String::new(),
                headers: vec![],
            },
            EditMark::default(),
            None,
            &names,
        );
        let d = store.detail(id).unwrap();
        assert_eq!(d.req_hold, Some(HoldOutcome::Forwarded));
        assert_eq!(d.res_hold, Some(HoldOutcome::Dropped));
        assert_eq!(d.trailers, vec![header("grpc-status", "0")]);
        assert_eq!(d.rules_applied.len(), 16);
        let many: Vec<Header> = (0..100).map(|i| header(&format!("t{i}"), "v")).collect();
        store.set_trailers(id, many);
        assert_eq!(store.detail(id).unwrap().trailers.len(), 64);
        store.set_trailers(id, vec![header("big", &"x".repeat(9 * 1024))]);
        assert!(store.detail(id).unwrap().trailers.is_empty(), "over 8 KiB");
    }

    #[test]
    fn originals_count_against_the_metadata_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let max = 8 * 1024 * 1024;
        let limits = StoreLimits {
            max_meta: max,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let body = vec![b'o'; MAX_EDIT_BODY];
        let mut ids = vec![];
        for conn in 0..32 {
            let id = store.begin(new_flow(conn), vec![]);
            store.edit_request(
                id,
                &edited_head("POST", "/", vec![]),
                EditMark {
                    rules: false,
                    hand: true,
                },
                Some(original("GET / HTTP/1.1\r\n\r\n", Some(&body))),
                &[],
            );
            assert!(store.meta_used() <= max, "{}", store.meta_used());
            ids.push(id);
        }
        assert!(store.dropped() >= 24, "{}", store.dropped());
        assert!(store.detail(ids[0]).is_none());
        let last = store.detail(ids[31]).unwrap();
        assert_eq!(
            last.req_original.and_then(|o| o.body).map(|b| b.len()),
            Some(MAX_EDIT_BODY)
        );
        // Trailers count as well.
        let before = store.meta_used();
        store.set_trailers(ids[31], vec![header("grpc-message", &"m".repeat(4000))]);
        assert!(store.meta_used() >= before + 4000);
        // One original larger than the whole budget is not kept whole.
        let tiny = FlowStore::new(
            tmp.path().join("tiny"),
            StoreLimits {
                max_meta: 64 * 1024,
                ..StoreLimits::default()
            },
        );
        let id = tiny.begin(new_flow(1), vec![]);
        tiny.edit_request(
            id,
            &edited_head("POST", "/", vec![]),
            EditMark::default(),
            Some(Original {
                body_changed: true,
                ..original("GET / HTTP/1.1\r\n\r\n", Some(&body))
            }),
            &[],
        );
        assert!(tiny.meta_used() <= 64 * 1024, "{}", tiny.meta_used());
        let kept = tiny.detail(id).unwrap().req_original.unwrap();
        assert!(kept.body.is_none(), "the body was let go, the head stays");
        assert!(kept.body_changed, "and it still says the body changed");
    }

    #[test]
    fn a_redirect_package_is_certain_and_never_replaced_by_an_inferred_one() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        // A flow already on the connection, and one after the label.
        let before = store.begin(new_flow(5), vec![]);
        store.set_redirect_package_for_conn(DEVICE, 5, "com.a".into());
        let after = store.begin(new_flow(5), vec![]);
        for id in [before, after] {
            let s = store.detail(id).unwrap().summary;
            assert_eq!(s.package.as_deref(), Some("com.a"));
            assert_eq!(s.app_source, AppSource::Redirect);
        }
        // An inferred label for the same connection changes nothing.
        store.set_package_for_conn(DEVICE, 5, "unknown".into());
        let s = store.detail(after).unwrap().summary;
        assert_eq!(
            (s.package.as_deref(), s.app_source),
            (Some("com.a"), AppSource::Redirect)
        );
        // Other connections stay inferred.
        store.set_package_for_conn(DEVICE, 6, "com.b".into());
        let other = store.begin(new_flow(6), vec![]);
        assert_eq!(
            store.detail(other).unwrap().summary.app_source,
            AppSource::Inferred
        );
    }

    #[tokio::test]
    async fn wait_conn_package_returns_when_set() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(FlowStore::new(spill_dir(&tmp), StoreLimits::default()));
        assert_eq!(store.conn_package(DEVICE, 4), None);
        let setter = Arc::clone(&store);
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            setter.set_package_for_conn(DEVICE, 3, "com.other".into());
            tokio::time::sleep(Duration::from_millis(50)).await;
            setter.set_package_for_conn(DEVICE, 4, "com.example".into());
        });
        let started = Instant::now();
        let got = store
            .wait_conn_package(DEVICE, 4, Duration::from_secs(10))
            .await;
        assert_eq!(got.as_deref(), Some("com.example"));
        assert!(started.elapsed() < Duration::from_secs(5));
        task.await.unwrap();
        assert_eq!(
            store.conn_package(DEVICE, 4).as_deref(),
            Some("com.example")
        );
        // Already known: no wait.
        let got = store.wait_conn_package(DEVICE, 4, Duration::ZERO).await;
        assert_eq!(got.as_deref(), Some("com.example"));
    }

    #[tokio::test]
    async fn wait_conn_package_times_out_to_none() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        store.set_package_for_conn("another-device", 4, "com.example".into());
        let started = Instant::now();
        let got = store
            .wait_conn_package(DEVICE, 4, Duration::from_millis(100))
            .await;
        assert_eq!(got, None);
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn read_only_store_ignores_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let live = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let id = live.begin(new_flow(1), vec![header("accept", "*/*")]);
        live.respond(id, 200, vec![]);
        let record = FlowRecord::from_detail(live.detail(id).unwrap());
        let (store, skipped) = FlowStore::import_read_only(
            vec![record],
            &mut |_, _, _| Ok(false),
            tmp.path().join("loaded"),
            StoreLimits::default(),
        )
        .unwrap();
        assert_eq!(skipped, 0);
        let id = store.ids()[0];
        let version = store.version();
        let before = format!("{:?}", store.detail(id).unwrap());
        store.edit_request(
            id,
            &edited_head("POST", "/x", vec![]),
            EditMark {
                rules: true,
                hand: true,
            },
            Some(original("GET / HTTP/1.1\r\n\r\n", Some(b"b"))),
            &["r".to_string()],
        );
        store.edit_response(
            id,
            &ResponseHead {
                status: 500,
                reason: String::new(),
                headers: vec![],
            },
            EditMark {
                rules: true,
                hand: true,
            },
            None,
            &[],
        );
        store.set_hold(id, Side::Request, HoldOutcome::Dropped);
        store.set_trailers(id, vec![header("grpc-status", "0")]);
        let d = store.detail(id).unwrap();
        assert_eq!(format!("{d:?}"), before);
        assert_eq!(d.summary.method, "GET");
        assert!(d.req_original.is_none() && d.req_hold.is_none() && d.trailers.is_empty());
        assert_eq!(store.version(), version);
        assert!(store.shutdown(Duration::from_secs(5)));
    }

    fn ws_msg(dir: WsDir, data: Vec<u8>) -> WsMessage {
        WsMessage {
            at: OffsetDateTime::now_utc(),
            dir,
            kind: crate::ws::WsKind::Binary,
            len: data.len() as u64,
            data,
        }
    }

    #[test]
    fn ws_messages_are_capped_by_count_and_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let id = store.begin(new_flow(1), vec![]);
        // Bytes first: 256 messages of 64 KiB fill the 16 MiB.
        for _ in 0..(MAX_WS_KEPT / MAX_WS_MESSAGE_KEPT) {
            store.push_ws(id, ws_msg(WsDir::ToServer, vec![1; MAX_WS_MESSAGE_KEPT]));
        }
        store.push_ws(id, ws_msg(WsDir::ToClient, vec![2; 10]));
        let page = store.ws_page(id, 0, usize::MAX);
        assert_eq!(page.kept, MAX_WS_KEPT / MAX_WS_MESSAGE_KEPT);
        assert_eq!((page.total, page.dropped), (page.kept as u64 + 1, 1));
        let s = &store.summaries_since(0, 10).rows[0];
        assert_eq!(s.req_size, MAX_WS_KEPT as u64);
        assert_eq!(s.res_size, 10, "a message not kept still counts");

        // Then the count: empty messages up to 10 000.
        let other = store.begin(new_flow(2), vec![]);
        for _ in 0..MAX_WS_MESSAGES + 5 {
            store.push_ws(other, ws_msg(WsDir::ToClient, Vec::new()));
        }
        let page = store.ws_page(other, MAX_WS_MESSAGES - 2, 100);
        assert_eq!(page.messages.len(), 2);
        assert_eq!((page.kept, page.dropped), (MAX_WS_MESSAGES, 5));
        let row = store
            .summaries_since(0, 10)
            .rows
            .into_iter()
            .find(|r| r.id == other)
            .unwrap();
        assert_eq!(row.ws_messages, (MAX_WS_MESSAGES + 5) as u32);
    }

    #[test]
    fn a_message_over_64_kib_is_cut_when_stored() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let id = store.begin(new_flow(1), vec![]);
        let mut m = ws_msg(WsDir::ToServer, vec![3; MAX_WS_MESSAGE_KEPT + 100]);
        m.len = 1 << 30;
        store.push_ws(id, m);
        let page = store.ws_page(id, 0, 1);
        assert_eq!(page.messages[0].data.len(), MAX_WS_MESSAGE_KEPT);
        assert_eq!(page.messages[0].len, 1 << 30);
    }

    #[test]
    fn ws_messages_count_against_the_metadata_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            max_meta: 256 * 1024,
            ..StoreLimits::default()
        };
        let store = FlowStore::new(spill_dir(&tmp), limits);
        let big = || ws_msg(WsDir::ToServer, vec![4; MAX_WS_MESSAGE_KEPT]);
        let old = store.begin(new_flow(1), vec![]);
        for _ in 0..3 {
            store.push_ws(old, big());
        }
        assert_eq!(store.ws_page(old, 0, 10).kept, 3);
        // The older flow goes when that makes room.
        let id = store.begin(new_flow(2), vec![]);
        for _ in 0..2 {
            store.push_ws(id, big());
        }
        assert!(store.detail(old).is_none(), "the older flow made room");
        assert_eq!(store.ws_page(id, 0, 10).kept, 2);
        // Beyond what the flow can hold alone: counted, not kept.
        for _ in 0..6 {
            store.push_ws(id, big());
        }
        assert!(store.meta_used() <= 256 * 1024, "{}", store.meta_used());
        let page = store.ws_page(id, 0, 100);
        assert_eq!(page.total, 8);
        assert!(page.kept < 8 && page.kept >= 3, "{}", page.kept);
        assert_eq!(page.dropped, 8 - page.kept as u64);
        // Dropping the flow gives all of it back.
        store.clear();
        assert_eq!(store.meta_used(), 0);
    }

    #[test]
    fn a_gone_flow_takes_no_messages() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        store.push_ws(FlowId(99), ws_msg(WsDir::ToServer, vec![1]));
        assert_eq!(store.ws_page(FlowId(99), 0, 10), WsPage::default());
    }

    #[test]
    fn ids_of_device_filters_and_orders() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FlowStore::new(spill_dir(&tmp), StoreLimits::default());
        let other = |conn| NewFlow {
            device: "other-device".into(),
            ..new_flow(conn)
        };
        let a = store.begin(new_flow(1), vec![]);
        let x = store.begin(other(2), vec![]);
        let b = store.begin(new_flow(3), vec![]);
        // A later change to `a` doesn't move it.
        store.respond(a, 200, vec![]);
        store.finish(a, FlowState::Complete);
        let c = store.begin(new_flow(4), vec![]);
        assert_eq!(store.ids_of_device(DEVICE), vec![a, b, c]);
        assert_eq!(store.ids_of_device("other-device"), vec![x]);
        assert!(store.ids_of_device("nobody").is_empty());
        store.clear();
        assert!(store.ids_of_device(DEVICE).is_empty());
    }
}
