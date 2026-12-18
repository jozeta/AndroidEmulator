//! The Traffic matcher: matches the highlight words in every completed flow
//! of the store shown (its URL, both heads and both bodies, decoded as the
//! analysis reads them, at most 1 MiB a side), in batches on blocking
//! workers, never on the command loop or the proxy path.
//!
//! It publishes a [`TrafficHighlights`] snapshot tagged with the store's
//! epoch and the matcher's generation; another epoch or generation starts
//! over. With no word to match it idles.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use aemu_proxy::{FlowId, FlowState, FlowStore, Header, Side};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::{FlowPart, HighlightSource, Highlighter, JumpTarget, MAX_MATCH_TEXT, MatchList};
use crate::analysis::body_with_info;
use crate::proxy::Shown;

/// Flows matched per blocking step.
const BATCH: usize = 200;
/// `Event::HighlightsChanged` comes at most this often.
pub(crate) const CHANGED_EVERY: Duration = Duration::from_millis(500);
/// How often the worker looks for new or completed flows when idle.
const POLL: Duration = Duration::from_millis(250);
/// Rows per pull from the store (its own cap).
const PULL: usize = 2000;
/// At most this many devices keep matches. A loaded session can name any
/// number of devices, but only those with a window are shown; matches on
/// the others are counted, not kept.
pub const MAX_DEVICES: usize = 16;
/// How long quit waits for the worker to end.
const QUIT_WAIT: Duration = Duration::from_secs(3);

/// The Traffic matches of the store shown, as the worker last published them.
#[derive(Clone, Default)]
pub struct TrafficHighlights {
    /// The epoch of the store matched (`CoreHandle::flows`): use these only
    /// while that store is shown.
    pub epoch: u64,
    /// The matcher's generation (`Highlighter::generation`) they were made with.
    pub generation: u64,
    /// New with each published snapshot.
    pub version: u64,
    /// Each device's matches, by `FlowSummary::device`.
    pub by_device: HashMap<String, Arc<MatchList>>,
    /// Completed flows not matched yet.
    pub pending: usize,
    /// Bodies that couldn't be read (an encoding other than gzip or
    /// deflate, damaged data, gone from the store), skipped.
    pub unreadable: usize,
    /// Devices with matches past [`MAX_DEVICES`], whose matches weren't kept.
    pub devices_left_out: usize,
    /// The entries those devices would have had.
    pub entries_left_out: u64,
}

impl fmt::Debug for TrafficHighlights {
    /// Counts only: matches hold untrusted, maybe secret text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficHighlights")
            .field("epoch", &self.epoch)
            .field("generation", &self.generation)
            .field("version", &self.version)
            .field("devices", &self.by_device.len())
            .field("pending", &self.pending)
            .field("unreadable", &self.unreadable)
            .field("devices_left_out", &self.devices_left_out)
            .field("entries_left_out", &self.entries_left_out)
            .finish()
    }
}

/// Says the Traffic matches changed (sends `Event::HighlightsChanged`).
pub(crate) type TrafficEmit = Arc<dyn Fn() + Send + Sync>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The Traffic matcher: one for the app, over whichever store is shown.
pub(crate) struct TrafficMatcher {
    snap: Mutex<Arc<TrafficHighlights>>,
    versions: AtomicU64,
    /// The matcher to use; the worker starts over when its generation changes.
    matcher: Arc<Mutex<Arc<Highlighter>>>,
    wake: Arc<Notify>,
    cancel: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
    running: Arc<AtomicUsize>,
    /// Quit has begun: the worker doesn't start (again).
    closed: AtomicBool,
    /// Every flow matched, in order (tests).
    #[cfg(test)]
    matched: Arc<Mutex<Vec<FlowId>>>,
}

impl Default for TrafficMatcher {
    fn default() -> Self {
        TrafficMatcher {
            snap: Mutex::default(),
            versions: AtomicU64::new(0),
            matcher: Arc::new(Mutex::new(Arc::new(Highlighter::empty()))),
            wake: Arc::new(Notify::new()),
            cancel: CancellationToken::new(),
            task: Mutex::new(None),
            running: Arc::default(),
            closed: AtomicBool::new(false),
            #[cfg(test)]
            matched: Arc::default(),
        }
    }
}

impl TrafficMatcher {
    /// The matches as last published.
    pub(crate) fn snapshot(&self) -> Arc<TrafficHighlights> {
        Arc::clone(&lock(&self.snap))
    }

    /// Uses `matcher` from now on, unless one of a later generation is in
    /// use already (so a late caller can't put an older list back). A new
    /// generation makes the worker start over.
    pub(crate) fn set_matcher(&self, matcher: Arc<Highlighter>) {
        {
            let mut current = lock(&self.matcher);
            if matcher.generation() < current.generation() {
                return;
            }
            *current = matcher;
        }
        self.wake.notify_one();
    }

    /// Starts the worker over the store `shown` (once; not after quit).
    /// Needs a tokio runtime.
    pub(crate) fn start(self: &Arc<Self>, shown: Shown, emit: TrafficEmit) {
        let mut task = lock(&self.task);
        if task.is_some() || self.closed.load(Ordering::SeqCst) {
            return;
        }
        self.running.fetch_add(1, Ordering::SeqCst);
        let running = Running(Arc::clone(&self.running));
        let job = Job {
            owner: Arc::downgrade(self),
            shown,
            matcher: Arc::clone(&self.matcher),
            wake: Arc::clone(&self.wake),
            cancel: self.cancel.clone(),
            emit,
            #[cfg(test)]
            log: Arc::clone(&self.matched),
        };
        *task = Some(tokio::spawn(async move {
            let _running = running;
            job.run().await;
        }));
    }

    /// Quit: the worker ends (waited for, at most [`QUIT_WAIT`]) and
    /// doesn't start again.
    pub(crate) async fn quit(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cancel.cancel();
        let task = lock(&self.task).take();
        if let Some(task) = task
            && tokio::time::timeout(QUIT_WAIT, task).await.is_err()
        {
            tracing::warn!("the traffic highlight worker took too long to end");
        }
    }

    /// Worker tasks still running (tests).
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }

    /// Every flow matched so far, in order (tests).
    #[cfg(test)]
    pub(crate) fn matched_log(&self) -> Vec<FlowId> {
        lock(&self.matched).clone()
    }

    fn publish(&self, w: &Work) {
        let version = self.versions.fetch_add(1, Ordering::SeqCst) + 1;
        *lock(&self.snap) = Arc::new(TrafficHighlights {
            epoch: w.shown_epoch,
            generation: w.matcher.generation(),
            version,
            by_device: w.by_device.clone(),
            pending: w.queue.len(),
            unreadable: w.unreadable,
            devices_left_out: w.left_out_devices.len(),
            entries_left_out: w.left_out_entries,
        });
    }
}

/// Counts the worker task while it lives.
struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The worker task.
struct Job {
    owner: Weak<TrafficMatcher>,
    shown: Shown,
    matcher: Arc<Mutex<Arc<Highlighter>>>,
    wake: Arc<Notify>,
    cancel: CancellationToken,
    emit: TrafficEmit,
    #[cfg(test)]
    log: Arc<Mutex<Vec<FlowId>>>,
}

impl Job {
    async fn run(self) {
        let mut work: Option<Work> = None;
        let mut last_emit: Option<Instant> = None;
        let mut dirty = false;
        loop {
            if self.cancel.is_cancelled() {
                return;
            }
            let (store, shown_epoch) = {
                let shown = lock(&self.shown);
                (Arc::clone(&shown.0), shown.1)
            };
            let matcher = Arc::clone(&lock(&self.matcher));
            let w = match work.take() {
                Some(mut w) if w.shown_epoch == shown_epoch && w.matcher.same_words(&matcher) => {
                    if w.matcher.generation() != matcher.generation() {
                        // Only colours or the order changed: the matches
                        // stand (entries name words by key); a new snapshot
                        // of the new generation lets the views repaint.
                        w.matcher = matcher;
                        dirty = true;
                    }
                    w
                }
                // The first store, another store, or other words: everything
                // starts over (the old snapshot is ignored meanwhile).
                _ => {
                    dirty = true;
                    self.new_work(store, shown_epoch, matcher)
                }
            };
            if !w.busy() {
                work = Some(w);
                if dirty {
                    // Events at most every CHANGED_EVERY.
                    let wait = last_emit.map_or(Duration::ZERO, |t| {
                        CHANGED_EVERY.saturating_sub(t.elapsed())
                    });
                    // Not cut short by a new matcher: the throttle holds.
                    if !wait.is_zero() && !self.sleep_quiet(wait).await {
                        return;
                    }
                    let Some(w) = &work else { return };
                    if self.stale(w) {
                        continue;
                    }
                    if !self.publish(w) {
                        return;
                    }
                    last_emit = Some(Instant::now());
                    dirty = false;
                    continue;
                }
                // Idle (also with no word to match): a new matcher wakes it.
                if !self.sleep(POLL).await {
                    return;
                }
                continue;
            }
            // The batch stops at the next flow once it is cancelled or stale.
            let stop = {
                let cancel = self.cancel.clone();
                let shown = Arc::clone(&self.shown);
                let cell = Arc::clone(&self.matcher);
                let (epoch, words) = (w.shown_epoch, Arc::clone(&w.matcher));
                move || {
                    cancel.is_cancelled()
                        || lock(&shown).1 != epoch
                        || !lock(&cell).same_words(&words)
                }
            };
            let mut w = w;
            let step = tokio::task::spawn_blocking(move || {
                w.step(&stop);
                w
            });
            let Ok(mut w) = step.await else {
                tracing::warn!(
                    "a traffic highlight step failed; traffic highlights stop until the app restarts"
                );
                return;
            };
            if self.stale(&w) {
                // Another store or matcher now: dropped; the loop starts over.
                work = Some(w);
                continue;
            }
            dirty |= std::mem::take(&mut w.changed);
            if dirty && last_emit.is_none_or(|t| t.elapsed() >= CHANGED_EVERY) {
                if !self.publish(&w) {
                    return;
                }
                last_emit = Some(Instant::now());
                dirty = false;
            }
            work = Some(w);
        }
    }

    /// Sleeps `d`, or less when a new matcher comes; `false` when
    /// cancelled meanwhile.
    async fn sleep(&self, d: Duration) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            () = tokio::time::sleep(d) => true,
            () = self.wake.notified() => true,
        }
    }

    /// Sleeps `d` whatever else comes; `false` when cancelled meanwhile.
    async fn sleep_quiet(&self, d: Duration) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            () = tokio::time::sleep(d) => true,
        }
    }

    #[cfg(test)]
    fn new_work(&self, store: Arc<FlowStore>, shown_epoch: u64, matcher: Arc<Highlighter>) -> Work {
        Work::new(store, shown_epoch, matcher, Arc::clone(&self.log))
    }

    #[cfg(not(test))]
    fn new_work(&self, store: Arc<FlowStore>, shown_epoch: u64, matcher: Arc<Highlighter>) -> Work {
        Work::new(store, shown_epoch, matcher)
    }

    /// Whether another store is shown, or other words are matched, than
    /// the ones `w` matched with (colours or order alone don't count).
    fn stale(&self, w: &Work) -> bool {
        lock(&self.shown).1 != w.shown_epoch || !lock(&self.matcher).same_words(&w.matcher)
    }

    /// Publishes `w`'s matches and says so; `false` when the worker is to
    /// end (quit, or the core is gone).
    fn publish(&self, w: &Work) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let Some(owner) = self.owner.upgrade() else {
            return false;
        };
        owner.publish(w);
        (self.emit)();
        true
    }
}

/// The matching of one store with one matcher; moved into each blocking step.
struct Work {
    store: Arc<FlowStore>,
    /// The epoch of the store shown (`CoreHandle::flows`).
    shown_epoch: u64,
    matcher: Arc<Highlighter>,
    /// The store's own epoch (new when it is cleared).
    flow_epoch: Option<u64>,
    next_seq: u64,
    /// `FlowStore::version` at the last pull.
    seen_version: Option<(u64, u64)>,
    /// Completed flows taken in (matched or queued).
    seen: HashSet<FlowId>,
    /// Flows to match, newest first; taken from the end, so the oldest is
    /// matched first and each bucket ends up with the newest.
    queue: Vec<FlowId>,
    by_device: HashMap<String, Arc<MatchList>>,
    unreadable: usize,
    /// Devices past `MAX_DEVICES` with matches, and their entries.
    left_out_devices: HashSet<String>,
    left_out_entries: u64,
    /// The store's oldest flow at the last pull.
    oldest: FlowId,
    /// Something to publish since the last step.
    changed: bool,
    #[cfg(test)]
    log: Arc<Mutex<Vec<FlowId>>>,
}

impl Work {
    fn new(
        store: Arc<FlowStore>,
        shown_epoch: u64,
        matcher: Arc<Highlighter>,
        #[cfg(test)] log: Arc<Mutex<Vec<FlowId>>>,
    ) -> Work {
        Work {
            store,
            shown_epoch,
            matcher,
            flow_epoch: None,
            next_seq: 0,
            seen_version: None,
            seen: HashSet::new(),
            queue: Vec::new(),
            by_device: HashMap::new(),
            unreadable: 0,
            left_out_devices: HashSet::new(),
            left_out_entries: 0,
            oldest: FlowId(0),
            changed: true,
            #[cfg(test)]
            log,
        }
    }

    /// Whether there is anything to do: words to match, and flows queued or
    /// a changed store.
    fn busy(&self) -> bool {
        !self.matcher.is_empty()
            && (!self.queue.is_empty() || self.seen_version != Some(self.store.version()))
    }

    /// Takes in the flows that completed since the last pull; a cleared
    /// store starts over, and flows the store dropped are forgotten (their
    /// entries stay until they fall off; a jump finds them gone). Blocking.
    fn pull(&mut self) {
        let version = self.store.version();
        if self.seen_version == Some(version) {
            return;
        }
        let mut added = false;
        loop {
            let mut pull = self.store.summaries_since(self.next_seq, PULL);
            if self.flow_epoch != Some(pull.epoch) {
                if self.flow_epoch.is_some() {
                    self.next_seq = 0;
                    self.seen.clear();
                    self.queue.clear();
                    self.by_device.clear();
                    self.unreadable = 0;
                    self.left_out_devices.clear();
                    self.left_out_entries = 0;
                    self.oldest = FlowId(0);
                    self.changed = true;
                    pull = self.store.summaries_since(0, PULL);
                }
                self.flow_epoch = Some(pull.epoch);
            }
            let full = pull.rows.len() >= PULL;
            for row in pull.rows {
                if row.state != FlowState::Pending && self.seen.insert(row.id) {
                    self.queue.push(row.id);
                    added = true;
                }
            }
            self.next_seq = self.next_seq.max(pull.next_seq);
            let oldest = pull.oldest_id;
            if oldest > self.oldest {
                self.oldest = oldest;
                self.seen.retain(|id| *id >= oldest);
                self.queue.retain(|id| *id >= oldest);
            }
            if !full {
                break;
            }
        }
        if added {
            self.queue.sort_unstable_by(|a, b| b.cmp(a));
            self.changed = true;
        }
        self.seen_version = Some(version);
    }

    /// Pulls, then matches up to [`BATCH`] flows, oldest first, stopping
    /// before the next flow once `stop` says so (quit, or the work went
    /// stale). Blocking.
    fn step(&mut self, stop: &dyn Fn() -> bool) {
        self.pull();
        if self.queue.is_empty() {
            return;
        }
        // Bytes still queued for the spill writer must be on disk first.
        self.store.sync();
        for _ in 0..BATCH {
            if stop() {
                return;
            }
            let Some(id) = self.queue.pop() else {
                break;
            };
            self.match_flow(id);
            self.changed = true;
        }
    }

    /// Matches flow `id`'s URL, heads and bodies (once).
    fn match_flow(&mut self, id: FlowId) {
        #[cfg(test)]
        lock(&self.log).push(id);
        let Some(d) = self.store.detail(id) else {
            // Dropped from the store meanwhile.
            return;
        };
        let s = &d.summary;
        let time = clock(s.started);
        let epoch = self.shown_epoch;
        let mut found = MatchList::default();
        let mut add = |text: &str, part: FlowPart| {
            found.add_text(&self.matcher, HighlightSource::Traffic, &time, text, || {
                JumpTarget::Flow { epoch, id, part }
            });
        };
        add(&s.url(), FlowPart::Url);
        add(&head_text(&d.req_headers), FlowPart::RequestHeaders);
        add(&head_text(&d.res_headers), FlowPart::ResponseHeaders);
        let mut unreadable = 0;
        for (side, info, part) in [
            (Side::Request, &d.req_body, FlowPart::RequestBody),
            (Side::Response, &d.res_body, FlowPart::ResponseBody),
        ] {
            // At most ANALYSIS_BODY bytes, decoded with the same cap.
            let body = body_with_info(&self.store, id, side, info);
            match body.search_text() {
                Some(text) => add(&text, part),
                None => unreadable += 1,
            }
        }
        self.unreadable += unreadable;
        if found.added() == 0 {
            return;
        }
        // A device past the cap is counted, not kept (a hostile session can
        // name any number of them).
        if !self.by_device.contains_key(&s.device) && self.by_device.len() >= MAX_DEVICES {
            self.left_out_entries = self.left_out_entries.saturating_add(found.added());
            self.left_out_devices.insert(s.device.clone());
            return;
        }
        // Only a device with a match is touched; a list the last snapshot
        // shares is copied once before it changes.
        let list = self.by_device.entry(s.device.clone()).or_default();
        Arc::make_mut(list).append(found);
    }
}

/// A head as `Name: value` lines, cut once it reaches [`MAX_MATCH_TEXT`]
/// bytes (the matcher reads no more).
fn head_text(headers: &[Header]) -> String {
    let mut out = String::new();
    for h in headers {
        if out.len() >= MAX_MATCH_TEXT {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&h.name);
        out.push_str(": ");
        out.push_str(&String::from_utf8_lossy(&h.value));
    }
    out
}

/// `t` in this computer's local time as `HH:MM:SS`.
fn clock(t: time::OffsetDateTime) -> String {
    let t = crate::timeline::local(t);
    format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::super::{
        FlowPart, HighlightColor, HighlightSource, HighlightWord, JumpTarget, MAX_MARKS_PER_WORD,
        PresetColor,
    };
    use super::*;
    use crate::analysis::testing::{gzip, header};
    use aemu_proxy::{NewFlow, Protocol, StoreLimits, Transport};

    fn word(pattern: &str) -> HighlightWord {
        HighlightWord {
            pattern: pattern.to_string(),
            regex: false,
            match_case: false,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        }
    }

    fn matcher(words: &[&str], generation: u64) -> Arc<Highlighter> {
        let words: Vec<HighlightWord> = words.iter().map(|w| word(w)).collect();
        Arc::new(Highlighter::compile(&words, generation).0)
    }

    /// One flow to test.
    struct F<'a> {
        device: &'a str,
        path: &'a str,
        req_headers: Vec<Header>,
        req: &'a [u8],
        res_headers: Vec<Header>,
        res: &'a [u8],
        pending: bool,
    }

    impl Default for F<'_> {
        fn default() -> Self {
            F {
                device: "Phone",
                path: "/",
                req_headers: vec![],
                req: b"",
                res_headers: vec![],
                res: b"",
                pending: false,
            }
        }
    }

    fn add(store: &FlowStore, f: F<'_>) -> FlowId {
        let id = store.begin(
            NewFlow {
                started: time::OffsetDateTime::now_utc(),
                device: f.device.into(),
                conn: 1,
                method: "POST".into(),
                scheme: "https".into(),
                host: "api.example.com".into(),
                path: f.path.into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_proxy::Origin::Device,
            },
            f.req_headers,
        );
        let mut sink = store.body_sink(id, Side::Request);
        sink.write(f.req);
        sink.close();
        if !f.pending {
            finish(store, id, f.res_headers, f.res);
        }
        id
    }

    fn finish(store: &FlowStore, id: FlowId, headers: Vec<Header>, res: &[u8]) {
        crate::analysis::testing::finish(store, id, headers, res);
    }

    struct Rig {
        _dir: tempfile::TempDir,
        store: Arc<FlowStore>,
        shown: Shown,
        traffic: Arc<TrafficMatcher>,
        emitted: Arc<Mutex<Vec<Instant>>>,
    }

    impl Rig {
        fn new() -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(FlowStore::new(
                dir.path().join("flows"),
                StoreLimits::default(),
            ));
            let shown: Shown = Arc::new(Mutex::new((Arc::clone(&store), 1)));
            Rig {
                _dir: dir,
                store,
                shown,
                traffic: Arc::new(TrafficMatcher::default()),
                emitted: Arc::default(),
            }
        }

        fn start(&self) {
            let log = Arc::clone(&self.emitted);
            let emit: TrafficEmit = Arc::new(move || log.lock().unwrap().push(Instant::now()));
            self.traffic.start(Arc::clone(&self.shown), emit);
        }

        /// Waits (at most 15 s) until the snapshot passes `ok`.
        async fn until(&self, ok: impl Fn(&TrafficHighlights) -> bool) -> Arc<TrafficHighlights> {
            let end = Instant::now() + Duration::from_secs(15);
            loop {
                let s = self.traffic.snapshot();
                if ok(&s) {
                    return s;
                }
                assert!(Instant::now() < end, "{s:?}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// The entries of `w` on `device`, oldest first.
    fn entries(s: &TrafficHighlights, device: &str, w: &str) -> Vec<super::super::MatchEntry> {
        s.by_device
            .get(device)
            .and_then(|l| l.bucket(word(w).key(), HighlightSource::Traffic))
            .map(|b| b.entries.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn parts(list: &[super::super::MatchEntry]) -> Vec<FlowPart> {
        list.iter()
            .map(|e| match e.target {
                JumpTarget::Flow { part, .. } => part,
                ref other => panic!("{other:?}"),
            })
            .collect()
    }

    fn done(s: &TrafficHighlights, generation: u64) -> bool {
        s.generation == generation && s.pending == 0 && s.version > 0
    }

    #[tokio::test]
    async fn matches_url_headers_and_bodies_with_parts() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["needle"], 7));
        let id = add(
            &rig.store,
            F {
                path: "/find/Needle?q=1",
                req_headers: vec![header("x-hay", "a needle here")],
                req: b"request NEEDLE body",
                res_headers: vec![header("x-found", "needle")],
                res: b"response needle body",
                ..F::default()
            },
        );
        // A flow without the word adds nothing.
        add(&rig.store, F::default());
        rig.start();
        let s = rig
            .until(|s| done(s, 7) && !entries(s, "Phone", "needle").is_empty())
            .await;
        assert_eq!(s.epoch, 1);
        let got = entries(&s, "Phone", "needle");
        let mut ps = parts(&got);
        ps.sort_by_key(|p| *p as u8);
        assert_eq!(
            ps,
            [
                FlowPart::Url,
                FlowPart::RequestHeaders,
                FlowPart::ResponseHeaders,
                FlowPart::RequestBody,
                FlowPart::ResponseBody
            ]
        );
        for e in &got {
            assert!(
                matches!(e.target, JumpTarget::Flow { epoch: 1, id: i, .. } if i == id),
                "{:?}",
                e.target
            );
            // The flow's start time, HH:MM:SS.
            let t: Vec<&str> = e.time.split(':').collect();
            assert_eq!(t.len(), 3, "{}", e.time);
            assert!(
                t.iter()
                    .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_digit()))
            );
            assert_eq!(e.hits, 1);
        }
        // The heads are matched as `Name: value` lines.
        let head = got
            .iter()
            .find(|e| {
                matches!(
                    e.target,
                    JumpTarget::Flow {
                        part: FlowPart::ResponseHeaders,
                        ..
                    }
                )
            })
            .unwrap();
        let shown = head.snippet.shown(true);
        assert!(shown.text.contains("x-found: needle"), "{}", shown.text);
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn gzip_body_is_matched_decoded() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["inflated words"], 3));
        let z = gzip(b"these are the inflated words of the body");
        add(
            &rig.store,
            F {
                res_headers: vec![header("content-encoding", "gzip")],
                res: &z,
                ..F::default()
            },
        );
        rig.start();
        let s = rig
            .until(|s| done(s, 3) && !entries(s, "Phone", "inflated words").is_empty())
            .await;
        assert_eq!(
            parts(&entries(&s, "Phone", "inflated words")),
            [FlowPart::ResponseBody]
        );
        assert_eq!(s.unreadable, 0);
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn in_flight_flow_waits_until_complete() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["needle"], 2));
        let open = add(
            &rig.store,
            F {
                path: "/needle",
                pending: true,
                ..F::default()
            },
        );
        rig.start();
        rig.until(|s| done(s, 2)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(rig.traffic.matched_log().is_empty(), "still under way");
        assert!(entries(&rig.traffic.snapshot(), "Phone", "needle").is_empty());
        finish(&rig.store, open, vec![header("x", "needle")], b"");
        let s = rig
            .until(|s| entries(s, "Phone", "needle").len() == 2)
            .await;
        assert_eq!(
            parts(&entries(&s, "Phone", "needle")),
            [FlowPart::Url, FlowPart::ResponseHeaders]
        );
        assert_eq!(rig.traffic.matched_log(), [open], "once");
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn flows_split_by_device() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["needle"], 4));
        for (device, n) in [("Phone", 2), ("Tablet", 3)] {
            for _ in 0..n {
                add(
                    &rig.store,
                    F {
                        device,
                        path: "/needle",
                        ..F::default()
                    },
                );
            }
        }
        rig.start();
        let s = rig
            .until(|s| {
                done(s, 4)
                    && entries(s, "Phone", "needle").len() == 2
                    && entries(s, "Tablet", "needle").len() == 3
            })
            .await;
        assert_eq!(s.by_device.len(), 2);
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn new_generation_rematches_everything() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["alpha"], 10));
        let a = add(
            &rig.store,
            F {
                path: "/alpha/beta",
                ..F::default()
            },
        );
        let b = add(
            &rig.store,
            F {
                path: "/beta",
                ..F::default()
            },
        );
        rig.start();
        rig.until(|s| done(s, 10) && entries(s, "Phone", "alpha").len() == 1)
            .await;
        rig.traffic.set_matcher(matcher(&["beta"], 11));
        let s = rig
            .until(|s| done(s, 11) && entries(s, "Phone", "beta").len() == 2)
            .await;
        assert!(entries(&s, "Phone", "alpha").is_empty(), "old words gone");
        let mut log = rig.traffic.matched_log();
        log.sort_unstable();
        assert_eq!(log, [a, a, b, b], "every flow again");
        // An older list can't come back.
        rig.traffic.set_matcher(matcher(&["alpha"], 9));
        tokio::time::sleep(Duration::from_millis(400)).await;
        let s = rig.traffic.snapshot();
        assert_eq!(s.generation, 11);
        assert_eq!(entries(&s, "Phone", "beta").len(), 2);
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn epoch_change_starts_over_and_drops_old_results() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["needle"], 5));
        add(
            &rig.store,
            F {
                path: "/needle/old",
                ..F::default()
            },
        );
        rig.start();
        rig.until(|s| entries(s, "Phone", "needle").len() == 1)
            .await;
        // A cleared store: what was found goes.
        rig.store.clear();
        add(
            &rig.store,
            F {
                device: "Tablet",
                path: "/needle",
                ..F::default()
            },
        );
        let s = rig
            .until(|s| {
                entries(s, "Tablet", "needle").len() == 1
                    && entries(s, "Phone", "needle").is_empty()
            })
            .await;
        assert_eq!(s.epoch, 1);
        // Another store shown (a loaded session): its matches only.
        let dir = tempfile::tempdir().unwrap();
        let other = Arc::new(FlowStore::new(dir.path().join("s"), StoreLimits::default()));
        let theirs = add(
            &other,
            F {
                device: "Saved",
                path: "/needle",
                ..F::default()
            },
        );
        *rig.shown.lock().unwrap() = (Arc::clone(&other), 2);
        let s = rig
            .until(|s| s.epoch == 2 && done(s, 5) && entries(s, "Saved", "needle").len() == 1)
            .await;
        assert_eq!(s.by_device.keys().collect::<Vec<_>>(), ["Saved"]);
        assert!(matches!(
            entries(&s, "Saved", "needle")[0].target,
            JumpTarget::Flow { epoch: 2, id, .. } if id == theirs
        ));
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn huge_body_yields_one_entry_with_capped_hits() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["e"], 6));
        let body = "e".repeat(2 * 1024 * 1024);
        add(
            &rig.store,
            F {
                res: body.as_bytes(),
                ..F::default()
            },
        );
        rig.start();
        let s = rig
            .until(|s| done(s, 6) && !entries(s, "Phone", "e").is_empty())
            .await;
        let got = entries(&s, "Phone", "e");
        let body: Vec<_> = got
            .iter()
            .filter(|e| {
                matches!(
                    e.target,
                    JumpTarget::Flow {
                        part: FlowPart::ResponseBody,
                        ..
                    }
                )
            })
            .collect();
        assert_eq!(body.len(), 1, "one entry for the body");
        assert_eq!(body[0].hits as usize, MAX_MARKS_PER_WORD);
        assert!(body[0].capped);
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn unreadable_body_is_skipped() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["needle"], 8));
        add(
            &rig.store,
            F {
                res_headers: vec![header("content-encoding", "br"), header("x", "needle")],
                res: b"needle needle",
                ..F::default()
            },
        );
        rig.start();
        let s = rig.until(|s| done(s, 8) && s.unreadable == 1).await;
        assert_eq!(
            parts(&entries(&s, "Phone", "needle")),
            [FlowPart::ResponseHeaders],
            "the head still counts"
        );
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn empty_matcher_does_no_work() {
        let rig = Rig::new();
        for _ in 0..20 {
            add(
                &rig.store,
                F {
                    path: "/needle",
                    ..F::default()
                },
            );
        }
        rig.start();
        let s = rig.until(|s| s.version > 0).await;
        assert_eq!(s.pending, 0);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(rig.traffic.matched_log().is_empty(), "idle");
        assert!(rig.traffic.snapshot().by_device.is_empty());
        // A word wakes it.
        rig.traffic.set_matcher(matcher(&["needle"], 12));
        rig.until(|s| done(s, 12) && entries(s, "Phone", "needle").len() == 20)
            .await;
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn quit_ends_worker_within_limit() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["e"], 13));
        let body = "e".repeat(256 * 1024);
        for _ in 0..200 {
            add(
                &rig.store,
                F {
                    res: body.as_bytes(),
                    ..F::default()
                },
            );
        }
        rig.start();
        assert_eq!(rig.traffic.running(), 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t = Instant::now();
        rig.traffic.quit().await;
        assert!(t.elapsed() < QUIT_WAIT, "{:?}", t.elapsed());
        assert_eq!(rig.traffic.running(), 0);
        rig.start();
        assert_eq!(rig.traffic.running(), 0, "none after quit");
    }

    fn compiled(words: &[HighlightWord], generation: u64) -> Arc<Highlighter> {
        Arc::new(Highlighter::compile(words, generation).0)
    }

    /// The colour the matcher in `s`'s generation gives `key`.
    fn colour_of(hl: &Highlighter, key: super::super::WordKey) -> Option<HighlightColor> {
        (0..u16::try_from(super::super::MAX_WORDS).unwrap())
            .find(|i| hl.key(*i) == Some(key))
            .and_then(|i| hl.color(i))
    }

    #[tokio::test]
    async fn colour_change_keeps_matches_without_restart() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["needle", "other"], 20));
        for _ in 0..3 {
            add(
                &rig.store,
                F {
                    path: "/needle",
                    ..F::default()
                },
            );
        }
        rig.start();
        let before = rig
            .until(|s| done(s, 20) && entries(s, "Phone", "needle").len() == 3)
            .await;
        let emitted = rig.emitted.lock().unwrap().len();
        // Another colour and another order: the same words.
        let mut red = word("needle");
        red.color = HighlightColor::Preset(PresetColor::Red);
        let recoloured = compiled(&[word("other"), red], 21);
        rig.traffic.set_matcher(Arc::clone(&recoloured));
        let s = rig.until(|s| s.generation == 21).await;
        assert!(s.version > before.version);
        let got = entries(&s, "Phone", "needle");
        assert_eq!(got.len(), 3, "kept");
        for e in &got {
            assert_eq!(
                colour_of(&recoloured, e.word),
                Some(HighlightColor::Preset(PresetColor::Red))
            );
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(rig.traffic.matched_log().len(), 3, "not matched again");
        assert!(
            rig.emitted.lock().unwrap().len() > emitted,
            "HighlightsChanged so the views repaint"
        );
        // The list's badge count didn't grow either.
        let list = &rig.traffic.snapshot().by_device["Phone"];
        assert_eq!(list.added(), before.by_device["Phone"].added());
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn disabling_a_word_restarts() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["alpha", "beta"], 30));
        let id = add(
            &rig.store,
            F {
                path: "/alpha/beta",
                ..F::default()
            },
        );
        rig.start();
        rig.until(|s| done(s, 30) && entries(s, "Phone", "alpha").len() == 1)
            .await;
        let mut off = word("alpha");
        off.on = false;
        rig.traffic.set_matcher(compiled(&[off, word("beta")], 31));
        let s = rig
            .until(|s| done(s, 31) && entries(s, "Phone", "beta").len() == 1)
            .await;
        assert!(entries(&s, "Phone", "alpha").is_empty());
        assert_eq!(rig.traffic.matched_log(), [id, id], "matched again");
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn devices_beyond_the_cap_are_counted_not_kept() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["needle"], 40));
        let names: Vec<String> = (0..MAX_DEVICES + 5).map(|i| format!("dev{i:03}")).collect();
        for name in &names {
            add(
                &rig.store,
                F {
                    device: name,
                    path: "/needle",
                    ..F::default()
                },
            );
        }
        // A device already kept still gets its later matches.
        add(
            &rig.store,
            F {
                device: &names[0],
                path: "/needle/2",
                ..F::default()
            },
        );
        // A device without a match takes no place.
        add(
            &rig.store,
            F {
                device: "quiet",
                ..F::default()
            },
        );
        rig.start();
        let s = rig.until(|s| done(s, 40) && s.devices_left_out == 5).await;
        assert_eq!(s.by_device.len(), MAX_DEVICES);
        assert_eq!(s.entries_left_out, 5);
        assert_eq!(entries(&s, &names[0], "needle").len(), 2);
        assert!(s.by_device.contains_key(&names[MAX_DEVICES - 1]));
        assert!(!s.by_device.contains_key(&names[MAX_DEVICES]));
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn matcher_change_mid_batch_stops_it() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["absent"], 50));
        // Bodies that take a while to read: 1 MiB each once decoded.
        let z = gzip(&vec![b'x'; 1024 * 1024]);
        for _ in 0..BATCH {
            add(
                &rig.store,
                F {
                    res_headers: vec![header("content-encoding", "gzip")],
                    res: &z,
                    ..F::default()
                },
            );
        }
        rig.start();
        let end = Instant::now() + Duration::from_secs(15);
        while rig.traffic.matched_log().is_empty() {
            assert!(Instant::now() < end);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        rig.traffic.set_matcher(matcher(&["post"], 51));
        let s = rig.until(|s| done(s, 51)).await;
        assert_eq!(s.generation, 51);
        let log = rig.traffic.matched_log();
        assert!(
            log.len() < 2 * BATCH,
            "the first batch stopped: {}",
            log.len()
        );
        // Every flow was matched with the new words.
        let mut tail: Vec<FlowId> = log[log.len() - BATCH..].to_vec();
        tail.sort_unstable();
        tail.dedup();
        assert_eq!(tail.len(), BATCH);
        // The throttle held across the change.
        let times = rig.emitted.lock().unwrap().clone();
        for w in times.windows(2) {
            assert!(
                w[1] - w[0] >= Duration::from_millis(450),
                "{:?}",
                w[1] - w[0]
            );
        }
        rig.traffic.quit().await;
    }

    #[tokio::test]
    async fn changed_events_are_throttled() {
        let rig = Rig::new();
        rig.traffic.set_matcher(matcher(&["needle"], 14));
        rig.start();
        for _ in 0..30 {
            add(
                &rig.store,
                F {
                    path: "/needle",
                    ..F::default()
                },
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rig.until(|s| entries(s, "Phone", "needle").len() == 30)
            .await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        let times = rig.emitted.lock().unwrap().clone();
        assert!(times.len() >= 2, "{}", times.len());
        for w in times.windows(2) {
            assert!(
                w[1] - w[0] >= Duration::from_millis(450),
                "{:?}",
                w[1] - w[0]
            );
        }
        rig.traffic.quit().await;
    }

    #[test]
    fn snapshot_debug_has_counts_only() {
        let s = TrafficHighlights::default();
        let text = format!("{s:?}");
        assert!(text.contains("devices: 0"), "{text}");
    }
}
