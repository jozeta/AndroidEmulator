//! The bounded flow store.
//!
//! At most `max_flows` flows (the oldest are dropped and counted). Bodies
//! stay in memory up to `mem_body` each and `mem_total` together; larger
//! ones go to spill files (see `spill`) up to `max_body`, beyond which they
//! are cut and flagged `truncated`. Headers, URLs and other text are cut to
//! fixed lengths. Every change to a flow's row gives it a new `seq`, so the
//! UI pulls only what changed; `epoch` (bumped by `clear`) and the oldest
//! kept id tell it which rows to forget.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io::{self, Read};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use time::OffsetDateTime;

use crate::body::{BodySink, BodyState};
use crate::flow::{
    BodyForm, BodyInfo, FlowDetail, FlowId, FlowState, FlowSummary, Header, NewFlow, Pull, Side,
    StoreLimits,
};
use crate::spill::{Spill, SpillConfig, SpillKey};

/// Text cuts for fields the limits don't name (bytes, on a char boundary).
const MAX_SCHEME: usize = 32;
const MAX_METHOD: usize = 64;
const MAX_DEVICE: usize = 256;
const MAX_PACKAGE: usize = 256;
const MAX_HEADER_TEXT: usize = 256;
const MAX_ERROR: usize = 1024;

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
    /// Packages known per (device, connection), oldest first in `conn_order`.
    conn_packages: HashMap<(String, u64), String>,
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

    fn oldest_id(&self) -> FlowId {
        FlowId(self.flows.keys().next().copied().unwrap_or(self.next_id))
    }
}

pub(crate) struct Inner {
    limits: StoreLimits,
    read_only: bool,
    state: RwLock<State>,
    spill: Spill,
}

impl Inner {
    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores what fits of `chunk` for the body and counts all of it;
    /// returns how many leading bytes were stored. Never blocks on disk.
    pub(crate) fn sink_write(&self, id: FlowId, side: Side, chunk: &[u8]) -> usize {
        let limits = &self.limits;
        let mut guard = self.write();
        let st = &mut *guard;
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return 0;
        };
        let seen = chunk.len() as u64;
        match side {
            Side::Request => flow.summary.req_size = flow.summary.req_size.saturating_add(seen),
            Side::Response => flow.summary.res_size = flow.summary.res_size.saturating_add(seen),
        }
        let body = flow.body_mut(side);
        let mut stored = 0;
        if !body.truncated {
            let room = limits.max_body.saturating_sub(body.len);
            let take = usize::try_from(room).map_or(chunk.len(), |room| room.min(chunk.len()));
            let part = &chunk[..take];
            let key = SpillKey::raw(id.0, side);
            if take == 0 {
                // Nothing fits any more.
            } else if body.spilled {
                match self.spill.write(key, part.to_vec(), false) {
                    Ok(()) => stored = take,
                    Err(_) => body.truncated = true,
                }
            } else if body.mem.len() + take <= limits.mem_body
                && st.mem_used + take <= limits.mem_total
            {
                body.mem.extend_from_slice(part);
                st.mem_used += take;
                stored = take;
            } else {
                // Too large for memory: the whole body moves to its file.
                let mut bytes = std::mem::take(&mut body.mem);
                let held = bytes.len();
                bytes.extend_from_slice(part);
                match self.spill.write(key, bytes, true) {
                    Ok(()) => {
                        body.spilled = true;
                        st.mem_used = st.mem_used.saturating_sub(held);
                        stored = take;
                    }
                    Err(mut back) => {
                        back.truncate(held);
                        body.mem = back;
                        body.truncated = true;
                    }
                }
            }
            if take < chunk.len() {
                body.truncated = true;
            }
            body.len += stored as u64;
        }
        st.touch(id.0);
        stored
    }

    /// Records the finished body's hash and closes its spill file.
    pub(crate) fn sink_close(&self, id: FlowId, side: Side, sha256: String) {
        let mut st = self.write();
        if let Some(flow) = st.flows.get_mut(&id.0) {
            let body = flow.body_mut(side);
            body.sha256 = Some(sha256);
            if body.spilled {
                self.spill.close(SpillKey::raw(id.0, side));
            }
        }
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
        FlowStore {
            inner: Arc::new(Inner {
                limits,
                read_only: false,
                state: RwLock::new(State {
                    flows: BTreeMap::new(),
                    by_seq: BTreeMap::new(),
                    next_id: 1,
                    last_seq: 0,
                    epoch: 0,
                    dropped: 0,
                    mem_used: 0,
                    conn_packages: HashMap::new(),
                    conn_order: VecDeque::new(),
                }),
                spill: Spill::start(spill_dir, cfg),
            }),
        }
    }

    /// Adds a flow (dropping the oldest when full). Text is cut to the
    /// limits; a package known for the connection is applied.
    pub fn begin(&self, new: NewFlow, req_headers: Vec<Header>) -> FlowId {
        let inner = &self.inner;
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

        let mut guard = inner.write();
        let st = &mut *guard;
        while st.flows.len() >= limits.max_flows.max(1) {
            let Some((old, flow)) = st.flows.pop_first() else {
                break;
            };
            st.by_seq.remove(&flow.summary.seq);
            st.mem_used = st
                .mem_used
                .saturating_sub(flow.req.mem.len() + flow.res.mem.len());
            inner.remove_files(old, &flow);
            st.dropped += 1;
        }
        let id = st.next_id;
        st.next_id += 1;
        let package = st.conn_packages.get(&(device.clone(), new.conn)).cloned();
        let summary = FlowSummary {
            id: FlowId(id),
            seq: 0,
            conn: new.conn,
            started: new.started,
            device,
            package,
            method: cut(new.method, MAX_METHOD),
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
        };
        st.flows.insert(
            id,
            Flow {
                summary,
                req_headers,
                res_headers: Vec::new(),
                headers_truncated,
                req,
                res: BodyState::default(),
            },
        );
        st.touch(id);
        FlowId(id)
    }

    /// The sink for one side's body. One per side: a second one, or one for
    /// a flow no longer kept, stores nothing.
    pub fn body_sink(&self, id: FlowId, side: Side) -> BodySink {
        let mut st = self.inner.write();
        let live = st.flows.get_mut(&id.0).is_some_and(|flow| {
            let body = flow.body_mut(side);
            !std::mem::replace(&mut body.sink_taken, true)
        });
        BodySink::new(live.then(|| Arc::clone(&self.inner)), id, side)
    }

    pub fn respond(&self, id: FlowId, status: u16, headers: Vec<Header>) {
        let (headers, truncated) = cap_headers(headers, &self.inner.limits);
        let mut st = self.inner.write();
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        flow.summary.status = Some(status);
        flow.summary.content_type = header_text(&headers, "content-type");
        flow.res.encoding = header_text(&headers, "content-encoding");
        flow.res_headers = headers;
        flow.headers_truncated |= truncated;
        st.touch(id.0);
    }

    pub fn finish(&self, id: FlowId, state: FlowState) {
        let state = match state {
            FlowState::Error(text) => FlowState::Error(cut(text, MAX_ERROR)),
            other => other,
        };
        let mut st = self.inner.write();
        let Some(flow) = st.flows.get_mut(&id.0) else {
            return;
        };
        let elapsed = (OffsetDateTime::now_utc() - flow.summary.started).whole_milliseconds();
        flow.summary.duration_ms = Some(u64::try_from(elapsed.max(0)).unwrap_or(u64::MAX));
        flow.summary.state = state;
        st.touch(id.0);
    }

    /// Names the app behind one connection of a device: set on the flows
    /// already seen on it and remembered for later ones.
    pub fn set_package_for_conn(&self, device: &str, conn: u64, pkg: String) {
        let pkg = cut(pkg, MAX_PACKAGE);
        let mut guard = self.inner.write();
        let st = &mut *guard;
        let key = (device.to_string(), conn);
        if st.conn_packages.insert(key.clone(), pkg.clone()).is_none() {
            st.conn_order.push_back(key);
            while st.conn_order.len() > self.inner.limits.max_flows.max(1) {
                if let Some(old) = st.conn_order.pop_front() {
                    st.conn_packages.remove(&old);
                }
            }
        }
        let changed: Vec<u64> = st
            .flows
            .iter_mut()
            .filter(|(_, f)| {
                f.summary.conn == conn
                    && f.summary.device == device
                    && f.summary.package.as_deref() != Some(pkg.as_str())
            })
            .map(|(id, f)| {
                f.summary.package = Some(pkg.clone());
                *id
            })
            .collect();
        for id in changed {
            st.touch(id);
        }
    }

    /// The rows changed after `seq`, at most `max`, oldest change first.
    /// Continue with `next_seq`; on a new `epoch` start over, and forget
    /// rows below `oldest_id`.
    pub fn summaries_since(&self, seq: u64, max: usize) -> Pull {
        let st = self.inner.read();
        let mut rows = Vec::new();
        let mut next_seq = seq;
        for (&s, id) in st
            .by_seq
            .range((Bound::Excluded(seq), Bound::Unbounded))
            .take(max)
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
            Err(e) => {
                tracing::warn!(file = %key.file_name(), error = %e, "could not read a flow spill file");
                None
            }
        }
    }

    /// Keeps a decoded copy of a body (read from `decoded`, for example a
    /// gzip decoder over the raw bytes) in its own spill file, cut at
    /// `max_body`: a compression bomb stops there. Replaces an earlier copy.
    /// Blocking: run it on a worker thread.
    pub fn store_decoded(
        &self,
        id: FlowId,
        side: Side,
        decoded: impl Read,
    ) -> Result<(), StoreError> {
        let key = SpillKey::decoded(id.0, side);
        {
            let mut st = self.inner.write();
            let flow = st.flows.get_mut(&id.0).ok_or(StoreError::UnknownFlow)?;
            flow.body_mut(side).decoded = None;
        }
        if !self.inner.spill.usable() {
            return Err(StoreError::Io("no private folder for them".into()));
        }
        let path = self.inner.spill.path(key);
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(StoreError::Io(e.to_string()));
        }
        let (len, truncated) = match write_capped(&path, decoded, self.inner.limits.max_body) {
            Ok(done) => done,
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                return Err(StoreError::Io(e.to_string()));
            }
        };
        let mut st = self.inner.write();
        match st.flows.get_mut(&id.0) {
            Some(flow) => {
                flow.body_mut(side).decoded = Some((len, truncated));
                Ok(())
            }
            None => {
                // Dropped or cleared meanwhile.
                drop(st);
                let _ = std::fs::remove_file(&path);
                Err(StoreError::UnknownFlow)
            }
        }
    }

    /// Flows dropped because the store was full (since the last `clear`).
    pub fn dropped(&self) -> u64 {
        self.inner.read().dropped
    }

    /// Forgets every flow and removes their spill files; bumps `epoch`.
    /// Ids keep growing, so an old id never names a new flow.
    pub fn clear(&self) {
        let mut st = self.inner.write();
        st.flows.clear();
        st.by_seq.clear();
        st.mem_used = 0;
        st.dropped = 0;
        st.epoch += 1;
        self.inner.spill.remove_below(st.next_id);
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
}

/// Keeps headers in order until `max_headers` or `max_header_bytes` (names
/// plus values) would be passed; says whether any were left out.
fn cap_headers(headers: Vec<Header>, limits: &StoreLimits) -> (Vec<Header>, bool) {
    let mut kept = Vec::with_capacity(headers.len().min(limits.max_headers));
    let mut bytes = 0usize;
    let total = headers.len();
    for header in headers {
        let size = header.name.len() + header.value.len();
        if kept.len() >= limits.max_headers || bytes + size > limits.max_header_bytes {
            break;
        }
        bytes += size;
        kept.push(header);
    }
    let truncated = kept.len() < total;
    (kept, truncated)
}

/// The first header of that name (any case) as cut, lossy text.
fn header_text(headers: &[Header], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| {
            cut(
                String::from_utf8_lossy(&h.value).trim().to_string(),
                MAX_HEADER_TEXT,
            )
        })
}

/// `text` cut to at most `max` bytes on a char boundary.
fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Copies at most `max` bytes into a new private file; says whether the
/// reader had more.
fn write_capped(path: &Path, reader: impl Read, max: u64) -> io::Result<(u64, bool)> {
    let mut file = aemu_platform::create_private_file(path)?;
    let mut limited = reader.take(max);
    let len = io::copy(&mut limited, &mut file)?;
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
    use crate::flow::{Protocol, Transport};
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
        let pull = store.summaries_since(0, usize::MAX);
        assert_eq!(pull.rows.len(), 50_000);
        assert_eq!(pull.oldest_id, FlowId(first.0 + 5));
        assert!(pull.rows.iter().all(|r| r.id >= pull.oldest_id));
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
        assert_eq!(store.mem_used(), 10);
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
        assert_eq!(rest.epoch, 0);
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
        assert_eq!(after.epoch, before.epoch + 1);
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
        assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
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
}
