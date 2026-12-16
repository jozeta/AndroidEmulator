//! Body search for the traffic filter.
//!
//! The content keys (`body:`, `header:`, `req:`, `res:`) need the bodies,
//! which only the core can read. A window's Traffic tab sends its content
//! tokens with `ProxyCommand::Search`; one search per window then runs in
//! the background over the store shown: newest flows first, in batches of
//! [`BATCH`] on blocking workers (never on the command loop). Each body is
//! read through `analysis` (case ignored, at most 1 MiB of it, gzip and
//! deflate decoded); a body that can't be read never matches and is
//! counted. Flows still under way wait until they complete; flows that
//! complete later are searched as they come, until the query changes, the
//! search is stopped, the window closes or the app quits. A cleared store,
//! or another store shown, starts it over with a new generation.
//!
//! The results are a [`SearchSnapshot`] the UI pulls with
//! `CoreHandle::flow_search` after `Event::SearchProgress` (at most every
//! [`PROGRESS_EVERY`] per search).

use crate::analysis::{AnalysisBody, body_with_info};
use crate::flowquery::{BodyText, ContentQuery, FlowContent, FlowQuery};
use crate::proxy::Shown;
use aemu_proxy::{FlowId, FlowState, FlowStore, Side};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Flows searched per blocking step.
const BATCH: usize = 200;
/// `Event::SearchProgress` comes at most this often per search.
pub(crate) const PROGRESS_EVERY: Duration = Duration::from_millis(100);
/// How often a search with nothing left looks for new or completed flows.
const POLL: Duration = Duration::from_millis(100);
/// Rows per pull from the store (its own cap).
const PULL: usize = 2000;
/// How long quit waits for the searches to end.
const QUIT_WAIT: Duration = Duration::from_secs(3);

/// A window's search as it stands.
#[derive(Clone)]
pub struct SearchSnapshot {
    /// The content tokens searched for, as the window sent them.
    pub query: String,
    /// New for each query and each restart (a cleared or another store):
    /// results of another generation are gone.
    pub generation: u64,
    /// The flows whose content passes the query.
    pub matched: Arc<HashSet<FlowId>>,
    /// Flows searched so far, of `total` (completed flows found so far).
    pub checked: usize,
    pub total: usize,
    /// Bodies that couldn't be read (they never match).
    pub unsearchable: usize,
    /// Nothing is left to search now (it goes on with flows that complete
    /// later, unless it was stopped).
    pub done: bool,
    /// The epoch of the store searched (`CoreHandle::flows`): flow ids
    /// name other flows in another store, so the results apply only while
    /// that store is shown.
    pub store_epoch: u64,
}

impl fmt::Debug for SearchSnapshot {
    /// The query by its length only: it may quote a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SearchSnapshot")
            .field(
                "query",
                &format_args!("<{} chars>", self.query.chars().count()),
            )
            .field("generation", &self.generation)
            .field("matched", &self.matched.len())
            .field("checked", &self.checked)
            .field("total", &self.total)
            .field("unsearchable", &self.unsearchable)
            .field("done", &self.done)
            .field("store_epoch", &self.store_epoch)
            .finish()
    }
}

impl SearchSnapshot {
    fn new(query: String, generation: u64, store_epoch: u64) -> SearchSnapshot {
        SearchSnapshot {
            query,
            generation,
            matched: Arc::default(),
            checked: 0,
            total: 0,
            unsearchable: 0,
            done: false,
            store_epoch,
        }
    }
}

/// Says that window `window`'s search has news (sends the event).
pub(crate) type Emit = Arc<dyn Fn(&str) + Send + Sync>;

struct Entry {
    generation: u64,
    /// Still searching (not stopped).
    live: bool,
    cancel: CancellationToken,
    task: JoinHandle<()>,
    snap: SearchSnapshot,
}

/// Every window's search.
#[derive(Default)]
pub(crate) struct Searches {
    map: Mutex<HashMap<String, Entry>>,
    /// Searches replaced or closed whose task may still be ending.
    retired: Mutex<Vec<JoinHandle<()>>>,
    generations: AtomicU64,
    running: Arc<AtomicUsize>,
    /// Quit has begun: no new search.
    closed: AtomicBool,
    /// Runs after each blocking step (tests).
    #[cfg(test)]
    step_hook: Mutex<Option<StepHook>>,
}

#[cfg(test)]
type StepHook = Arc<dyn Fn() + Send + Sync>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Counts a search task while it lives.
struct Running(Arc<AtomicUsize>);

impl Running {
    fn new(count: &Arc<AtomicUsize>) -> Running {
        count.fetch_add(1, Ordering::SeqCst);
        Running(Arc::clone(count))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Searches {
    fn next_generation(&self) -> u64 {
        self.generations.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn retire(&self, entry: Entry) {
        entry.cancel.cancel();
        let mut retired = lock(&self.retired);
        retired.retain(|t| !t.is_finished());
        retired.push(entry.task);
    }

    /// Starts window `window`'s search for the content tokens of `query`
    /// over the store `shown`, ending the one it had. A query without
    /// content keys only ends it. Needs a tokio runtime.
    pub(crate) fn start(self: &Arc<Self>, window: &str, query: &str, shown: Shown, emit: Emit) {
        let content = FlowQuery::parse(query).0.content();
        let mut map = lock(&self.map);
        if let Some(old) = map.remove(window) {
            self.retire(old);
        }
        let Some(content) = content else {
            return;
        };
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let generation = self.next_generation();
        let store_epoch = lock(&shown).1;
        let cancel = CancellationToken::new();
        let job = Job {
            #[cfg(test)]
            hook: lock(&self.step_hook).clone(),
            searches: Arc::downgrade(self),
            window: window.to_owned(),
            generation,
            content: Arc::new(content),
            shown,
            cancel: cancel.clone(),
            emit,
        };
        let running = Running::new(&self.running);
        let task = tokio::spawn(async move {
            let _running = running;
            job.run().await;
        });
        map.insert(
            window.to_owned(),
            Entry {
                generation,
                live: true,
                cancel,
                task,
                snap: SearchSnapshot::new(query.to_owned(), generation, store_epoch),
            },
        );
    }

    /// Stops window `window`'s search: what it found so far stays, and it
    /// is `done`. Whether there was one searching.
    pub(crate) fn stop(&self, window: &str) -> bool {
        let mut map = lock(&self.map);
        let Some(e) = map.get_mut(window).filter(|e| e.live) else {
            return false;
        };
        e.cancel.cancel();
        e.live = false;
        e.snap.done = true;
        true
    }

    /// The search of `generation` failed: it ends as if stopped; whether
    /// it was still the window's.
    fn fail(&self, window: &str, generation: u64) -> bool {
        let mut map = lock(&self.map);
        match map.get_mut(window) {
            Some(e) if e.generation == generation && e.live => {
                e.live = false;
                e.snap.done = true;
                true
            }
            _ => false,
        }
    }

    /// Window `window` closed: its search ends and is forgotten.
    pub(crate) fn close(&self, window: &str) {
        let old = lock(&self.map).remove(window);
        if let Some(old) = old {
            self.retire(old);
        }
    }

    /// Quit: every search ends (waited for, at most [`QUIT_WAIT`]) and no
    /// new one starts.
    pub(crate) async fn quit(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let entries: Vec<Entry> = lock(&self.map).drain().map(|(_, e)| e).collect();
        let mut tasks: Vec<JoinHandle<()>> = std::mem::take(&mut *lock(&self.retired));
        for e in entries {
            e.cancel.cancel();
            tasks.push(e.task);
        }
        if tokio::time::timeout(QUIT_WAIT, futures::future::join_all(tasks))
            .await
            .is_err()
        {
            tracing::warn!("a traffic search took too long to end");
        }
    }

    /// Window `window`'s search as it stands, if it has one.
    pub(crate) fn snapshot(&self, window: &str) -> Option<SearchSnapshot> {
        lock(&self.map).get(window).map(|e| e.snap.clone())
    }

    #[cfg(test)]
    pub(crate) fn set_step_hook(&self, hook: StepHook) {
        *lock(&self.step_hook) = Some(hook);
    }

    /// Search tasks still running (also ones ending).
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }

    /// Puts `f` into window `window`'s snapshot while the search of
    /// `generation` is still the window's and searching; whether it is.
    fn update(&self, window: &str, generation: u64, f: impl FnOnce(&mut SearchSnapshot)) -> bool {
        let mut map = lock(&self.map);
        match map.get_mut(window) {
            Some(e) if e.generation == generation && e.live => {
                f(&mut e.snap);
                true
            }
            _ => false,
        }
    }

    /// The search of `generation` starts over (a cleared store, or the one
    /// of `store_epoch` shown): its new generation, or `None` when it is
    /// no longer the window's.
    fn renew(&self, window: &str, generation: u64, store_epoch: u64) -> Option<u64> {
        let mut map = lock(&self.map);
        let e = map.get_mut(window)?;
        if e.generation != generation || !e.live {
            return None;
        }
        let new = self.next_generation();
        e.generation = new;
        e.snap = SearchSnapshot::new(std::mem::take(&mut e.snap.query), new, store_epoch);
        Some(new)
    }
}

/// One search task.
struct Job {
    searches: Weak<Searches>,
    window: String,
    generation: u64,
    content: Arc<ContentQuery>,
    shown: Shown,
    cancel: CancellationToken,
    emit: Emit,
    #[cfg(test)]
    hook: Option<StepHook>,
}

impl Job {
    async fn run(mut self) {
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
            let mut w = match work.take() {
                Some(w) if w.shown_epoch == shown_epoch => w,
                old => {
                    // Another store: what was found in the old one goes.
                    if old.is_some() {
                        if !self.renew(shown_epoch) {
                            return;
                        }
                        dirty = true;
                    }
                    Work::new(store, shown_epoch)
                }
            };
            if !w.busy() {
                work = Some(w);
                if dirty {
                    // Events at most every PROGRESS_EVERY.
                    let wait = last_emit.map_or(Duration::ZERO, |t| {
                        PROGRESS_EVERY.saturating_sub(t.elapsed())
                    });
                    if !wait.is_zero() && !self.sleep(wait).await {
                        return;
                    }
                    let Some(w) = &mut work else { return };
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
                if !self.sleep(POLL).await {
                    return;
                }
                continue;
            }
            let cancel = self.cancel.clone();
            let content = Arc::clone(&self.content);
            #[cfg(test)]
            let hook = self.hook.clone();
            let step = tokio::task::spawn_blocking(move || {
                w.step(&content, &cancel);
                #[cfg(test)]
                if let Some(hook) = hook {
                    hook();
                }
                w
            });
            let Ok(mut w) = step.await else {
                tracing::warn!("a traffic search step failed");
                self.fail();
                return;
            };
            if self.stale(&w) {
                // Another store is shown now: this step's ids name other
                // flows there. Dropped; the loop starts over.
                work = Some(w);
                continue;
            }
            if std::mem::take(&mut w.restarted) && !self.renew(w.shown_epoch) {
                return;
            }
            dirty |= std::mem::take(&mut w.changed);
            if dirty && last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_EVERY) {
                if !self.publish(&mut w) {
                    return;
                }
                last_emit = Some(Instant::now());
                dirty = false;
            }
            work = Some(w);
        }
    }

    /// Sleeps `d`; `false` when cancelled meanwhile.
    async fn sleep(&self, d: Duration) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            () = tokio::time::sleep(d) => true,
        }
    }

    /// Whether another store is shown than the one `w` searched.
    fn stale(&self, w: &Work) -> bool {
        lock(&self.shown).1 != w.shown_epoch
    }

    /// A failed step: the search ends as if stopped, and the window is told.
    fn fail(&self) {
        if let Some(searches) = self.searches.upgrade()
            && searches.fail(&self.window, self.generation)
        {
            (self.emit)(&self.window);
        }
    }

    /// A new generation for a restart over the store of `store_epoch`;
    /// `false` when the search is no longer the window's.
    fn renew(&mut self, store_epoch: u64) -> bool {
        let Some(searches) = self.searches.upgrade() else {
            return false;
        };
        match searches.renew(&self.window, self.generation, store_epoch) {
            Some(g) => {
                self.generation = g;
                true
            }
            None => false,
        }
    }

    /// Puts the results into the window's snapshot and says so; `false`
    /// when the search is no longer the window's.
    fn publish(&self, w: &mut Work) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let Some(searches) = self.searches.upgrade() else {
            return false;
        };
        let matched = w.shared_matched();
        let ok = searches.update(&self.window, self.generation, |s| {
            s.matched = matched;
            s.checked = w.checked;
            s.total = w.total;
            s.unsearchable = w.unsearchable;
            s.done = w.queue.is_empty();
            s.store_epoch = w.shown_epoch;
        });
        if ok {
            (self.emit)(&self.window);
        }
        ok
    }
}

/// A search's progress over one store; moved into each blocking step.
struct Work {
    store: Arc<FlowStore>,
    /// The epoch of the store shown (`CoreHandle::flows`).
    shown_epoch: u64,
    /// The store's own epoch (new when it is cleared).
    flow_epoch: Option<u64>,
    next_seq: u64,
    /// `FlowStore::version` at the last pull.
    seen_version: Option<(u64, u64)>,
    /// Completed flows taken in (searched or queued).
    seen: HashSet<FlowId>,
    /// Flows to search, oldest first (taken from the end).
    queue: Vec<FlowId>,
    matched: HashSet<FlowId>,
    /// `matched` as last handed out, and whether it changed since.
    shared: Arc<HashSet<FlowId>>,
    matched_changed: bool,
    checked: usize,
    total: usize,
    unsearchable: usize,
    /// The store was cleared: everything starts over.
    restarted: bool,
    /// Something to tell since the last step.
    changed: bool,
}

impl Work {
    fn new(store: Arc<FlowStore>, shown_epoch: u64) -> Work {
        Work {
            store,
            shown_epoch,
            flow_epoch: None,
            next_seq: 0,
            seen_version: None,
            seen: HashSet::new(),
            queue: Vec::new(),
            matched: HashSet::new(),
            shared: Arc::default(),
            matched_changed: false,
            checked: 0,
            total: 0,
            unsearchable: 0,
            restarted: false,
            changed: true,
        }
    }

    /// Whether there is anything to do: flows queued, or the store changed.
    fn busy(&self) -> bool {
        !self.queue.is_empty() || self.seen_version != Some(self.store.version())
    }

    fn shared_matched(&mut self) -> Arc<HashSet<FlowId>> {
        if std::mem::take(&mut self.matched_changed) {
            self.shared = Arc::new(self.matched.clone());
        }
        Arc::clone(&self.shared)
    }

    fn reset(&mut self) {
        self.next_seq = 0;
        self.seen.clear();
        self.queue.clear();
        self.matched.clear();
        self.matched_changed = true;
        self.checked = 0;
        self.total = 0;
        self.unsearchable = 0;
    }

    /// Takes in the flows that completed since the last pull. Blocking.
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
                    self.reset();
                    self.restarted = true;
                    self.changed = true;
                    pull = self.store.summaries_since(0, PULL);
                }
                self.flow_epoch = Some(pull.epoch);
            }
            let full = pull.rows.len() >= PULL;
            for row in pull.rows {
                if row.state != FlowState::Pending && self.seen.insert(row.id) {
                    self.queue.push(row.id);
                    self.total += 1;
                    added = true;
                }
            }
            self.next_seq = self.next_seq.max(pull.next_seq);
            if !full {
                break;
            }
        }
        if added {
            self.queue.sort_unstable();
            self.changed = true;
        }
        self.seen_version = Some(version);
    }

    /// Pulls, then searches up to [`BATCH`] flows, newest first. Blocking.
    fn step(&mut self, q: &ContentQuery, cancel: &CancellationToken) {
        self.pull();
        if self.queue.is_empty() {
            return;
        }
        // Bytes still queued for the spill writer must be on disk first.
        self.store.sync();
        let sides = q.body_sides();
        for _ in 0..BATCH {
            if cancel.is_cancelled() {
                return;
            }
            let Some(id) = self.queue.pop() else {
                break;
            };
            self.check(id, q, sides);
            self.changed = true;
        }
    }

    /// Searches flow `id`.
    fn check(&mut self, id: FlowId, q: &ContentQuery, (rq, rs): (bool, bool)) {
        let Some(d) = self.store.detail(id) else {
            // Dropped from the store meanwhile.
            self.total = self.total.saturating_sub(1);
            return;
        };
        let read = |wanted: bool, side: Side, info| {
            if wanted {
                body_with_info(&self.store, id, side, info)
            } else {
                AnalysisBody::Empty
            }
        };
        let req = read(rq, Side::Request, &d.req_body);
        let res = read(rs, Side::Response, &d.res_body);
        let (req, res) = (req.search_text(), res.search_text());
        self.unsearchable += usize::from(req.is_none()) + usize::from(res.is_none());
        let c = FlowContent {
            req_headers: &d.req_headers,
            res_headers: &d.res_headers,
            req_body: body_text(&req),
            res_body: body_text(&res),
        };
        if q.matches(&c) {
            self.matched.insert(id);
            self.matched_changed = true;
        }
        self.checked += 1;
    }
}

fn body_text<'a>(t: &'a Option<Cow<'_, str>>) -> BodyText<'a> {
    match t {
        None => BodyText::Unsearchable,
        Some(s) if s.is_empty() => BodyText::Empty,
        Some(s) => BodyText::Text(s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::testing::*;
    use aemu_proxy::{FlowStore, StoreLimits};
    use std::sync::Mutex as StdMutex;
    use std::time::{Duration, Instant};

    struct Rig {
        _dir: tempfile::TempDir,
        store: Arc<FlowStore>,
        shown: Shown,
        searches: Arc<Searches>,
        emitted: Arc<StdMutex<Vec<(String, Instant)>>>,
    }

    impl Rig {
        fn new(limits: StoreLimits) -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(FlowStore::new(dir.path().join("flows"), limits));
            let shown: Shown = Arc::new(std::sync::Mutex::new((Arc::clone(&store), 1)));
            Rig {
                _dir: dir,
                store,
                shown,
                searches: Arc::new(Searches::default()),
                emitted: Arc::default(),
            }
        }

        fn start(&self, query: &str) {
            let log = Arc::clone(&self.emitted);
            let emit: Emit = Arc::new(move |w: &str| {
                log.lock().unwrap().push((w.to_owned(), Instant::now()));
            });
            self.searches
                .start("w", query, Arc::clone(&self.shown), emit);
        }

        fn snap(&self) -> SearchSnapshot {
            self.searches.snapshot("w").expect("a search")
        }

        /// Waits (at most 20 s) until the snapshot passes `ok`.
        async fn until(&self, ok: impl Fn(&SearchSnapshot) -> bool) -> SearchSnapshot {
            let end = Instant::now() + Duration::from_secs(20);
            loop {
                if let Some(s) = self.searches.snapshot("w")
                    && ok(&s)
                {
                    return s;
                }
                assert!(Instant::now() < end, "{:?}", self.searches.snapshot("w"));
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    fn done(s: &SearchSnapshot) -> bool {
        s.done && s.checked == s.total
    }

    #[tokio::test]
    async fn search_finds_a_word_in_a_spilled_body() {
        let rig = Rig::new(StoreLimits {
            mem_body: 1024,
            ..StoreLimits::default()
        });
        let mut big = vec![b'x'; 200 * 1024];
        big.extend_from_slice(b"the SECRET-Word is here");
        let hit = add_flow(&rig.store, "a.test", b"", vec![], &big, false);
        let miss = add_flow(
            &rig.store,
            "b.test",
            b"",
            vec![],
            &vec![b'y'; 200 * 1024],
            false,
        );
        assert!(rig.store.detail(hit).unwrap().res_body.len > 1024);
        rig.start("body:secret-word");
        let s = rig.until(done).await;
        assert_eq!(s.query, "body:secret-word");
        assert!(s.matched.contains(&hit));
        assert!(!s.matched.contains(&miss));
        assert_eq!((s.checked, s.total, s.unsearchable), (2, 2, 0));
        // Headers are searched too.
        rig.start("header:content-type");
        let s = rig
            .until(|s| done(s) && s.query.starts_with("header"))
            .await;
        assert_eq!(s.matched.len(), 2);
    }

    #[tokio::test]
    async fn search_decodes_gzip_for_matching() {
        let rig = Rig::new(StoreLimits::default());
        let z = gzip(b"{\"token\":\"Zebra\"}");
        let hit = add_flow(
            &rig.store,
            "a.test",
            b"",
            vec![header("content-encoding", "gzip")],
            &z,
            false,
        );
        let raw = add_flow(&rig.store, "b.test", b"", vec![], &z, false);
        rig.start("res:zebra");
        let s = rig.until(done).await;
        assert!(s.matched.contains(&hit));
        assert!(
            !s.matched.contains(&raw),
            "the compressed bytes don't hold it"
        );
    }

    #[tokio::test]
    async fn brotli_body_counts_as_unsearchable() {
        let rig = Rig::new(StoreLimits::default());
        let br = add_flow(
            &rig.store,
            "a.test",
            b"",
            vec![header("content-encoding", "br")],
            b"zebra",
            false,
        );
        let plain = add_flow(&rig.store, "b.test", b"", vec![], b"horse", false);
        rig.start("-body:zebra");
        let s = rig.until(done).await;
        assert_eq!(s.unsearchable, 1);
        assert!(!s.matched.contains(&br), "never matches, not even negated");
        assert!(s.matched.contains(&plain));
        // A header-only query never reads a body.
        rig.start("header:content-type");
        let s = rig
            .until(|s| done(s) && s.query.starts_with("header"))
            .await;
        assert_eq!(s.unsearchable, 0);
    }

    #[tokio::test]
    async fn new_query_cancels_the_old_search() {
        let rig = Rig::new(StoreLimits::default());
        for i in 0..3000 {
            add_flow(
                &rig.store,
                &format!("h{i}.test"),
                b"alpha",
                vec![],
                b"",
                false,
            );
        }
        rig.start("body:alpha");
        let first = rig.snap().generation;
        rig.start("body:beta");
        let s = rig.snap();
        assert!(s.generation > first);
        assert_eq!(s.query, "body:beta");
        assert!(s.matched.is_empty(), "the old results are gone");
        let s = rig.until(done).await;
        assert_eq!(s.query, "body:beta");
        assert!(s.matched.is_empty());
        assert_eq!(s.total, 3000);
        // One search per window.
        assert_eq!(rig.searches.running(), 1);
        // A query without content keys ends it.
        rig.start("host:x");
        assert!(rig.searches.snapshot("w").is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.searches.running(), 0);
    }

    #[tokio::test]
    async fn search_continues_with_flows_completed_later() {
        let rig = Rig::new(StoreLimits::default());
        let early = add_flow(&rig.store, "a.test", b"", vec![], b"kiwi", false);
        let pending = add_flow(&rig.store, "b.test", b"", vec![], b"", true);
        rig.start("body:kiwi");
        let s = rig.until(done).await;
        assert!(s.matched.contains(&early));
        assert_eq!(s.total, 1, "a pending flow waits");
        finish(&rig.store, pending, vec![], b"a kiwi too");
        let late = add_flow(&rig.store, "c.test", b"", vec![], b"kiwi again", false);
        let s = rig.until(|s| s.matched.len() == 3 && done(s)).await;
        assert!(s.matched.contains(&pending) && s.matched.contains(&late));
        assert_eq!(s.total, 3);
        // Progress events were spaced at least 100 ms apart.
        let times: Vec<Instant> = rig.emitted.lock().unwrap().iter().map(|e| e.1).collect();
        assert!(!times.is_empty());
        for w in times.windows(2) {
            assert!(
                w[1] - w[0] >= Duration::from_millis(90),
                "{:?}",
                w[1] - w[0]
            );
        }
        assert!(rig.emitted.lock().unwrap().iter().all(|e| e.0 == "w"));
    }

    #[tokio::test]
    async fn store_epoch_change_restarts_the_search() {
        let rig = Rig::new(StoreLimits::default());
        let old = add_flow(&rig.store, "a.test", b"", vec![], b"lime", false);
        rig.start("body:lime");
        let s = rig.until(done).await;
        assert!(s.matched.contains(&old));
        let generation = s.generation;
        rig.store.clear();
        let new = add_flow(&rig.store, "b.test", b"", vec![], b"lime", false);
        let s = rig
            .until(|s| s.generation != generation && done(s) && s.total == 1)
            .await;
        assert!(s.generation > generation);
        assert!(s.matched.contains(&new));
        assert!(!s.matched.contains(&old));
        // Another store shown (a loaded session) restarts it too.
        let dir = tempfile::tempdir().unwrap();
        let other = Arc::new(FlowStore::new(dir.path().join("s"), StoreLimits::default()));
        let theirs = add_flow(&other, "c.test", b"", vec![], b"lime", false);
        add_flow(&other, "d.test", b"", vec![], b"lemon", false);
        let generation = s.generation;
        *rig.shown.lock().unwrap() = (Arc::clone(&other), 2);
        let s = rig
            .until(|s| s.generation != generation && done(s) && s.total == 2)
            .await;
        assert_eq!(s.matched.iter().copied().collect::<Vec<_>>(), [theirs]);
        assert_eq!(s.store_epoch, 2);
    }

    /// The store shown changes while a step runs: what that step found in
    /// the old store is never published (its ids would name the new
    /// store's flows).
    #[tokio::test]
    async fn mid_batch_epoch_change_drops_the_batch() {
        let rig = Rig::new(StoreLimits::default());
        for i in 0..1000 {
            add_flow(
                &rig.store,
                &format!("h{i}.test"),
                b"alpha",
                vec![],
                b"",
                false,
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let other = Arc::new(FlowStore::new(dir.path().join("s"), StoreLimits::default()));
        for i in 0..3 {
            add_flow(&other, &format!("s{i}.test"), b"beta", vec![], b"", false);
        }
        let shown = Arc::clone(&rig.shown);
        let swapped = Arc::new(AtomicBool::new(false));
        let once = Arc::clone(&swapped);
        rig.searches.set_step_hook(Arc::new(move || {
            if !once.swap(true, Ordering::SeqCst) {
                *shown.lock().unwrap() = (Arc::clone(&other), 2);
            }
        }));
        let seen: Arc<StdMutex<Vec<SearchSnapshot>>> = Arc::default();
        let (log, searches) = (Arc::clone(&seen), Arc::downgrade(&rig.searches));
        let emit: Emit = Arc::new(move |w: &str| {
            if let Some(s) = searches.upgrade().and_then(|s| s.snapshot(w)) {
                log.lock().unwrap().push(s);
            }
        });
        rig.searches
            .start("w", "body:alpha", Arc::clone(&rig.shown), emit);
        let s = rig
            .until(|s| s.store_epoch == 2 && done(s) && s.total == 3)
            .await;
        assert!(swapped.load(Ordering::SeqCst));
        assert!(s.matched.is_empty());
        let seen = seen.lock().unwrap();
        assert!(!seen.is_empty());
        for s in seen.iter() {
            assert!(s.matched.is_empty(), "old-store ids published: {s:?}");
        }
    }

    #[tokio::test]
    async fn stop_search_ends_it() {
        let rig = Rig::new(StoreLimits::default());
        for i in 0..20_000 {
            add_flow(
                &rig.store,
                &format!("h{i}.test"),
                b"plum",
                vec![],
                b"",
                false,
            );
        }
        rig.start("body:plum");
        assert!(rig.searches.stop("w"));
        let s = rig.snap();
        assert!(s.done, "stopped");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(rig.searches.running(), 0);
        let after = rig.snap();
        assert_eq!(after.checked, s.checked, "nothing more is searched");
        assert!(after.checked < 20_000);
        assert!(!rig.searches.stop("x"), "no search there");
        // Closing the window forgets it.
        rig.searches.close("w");
        assert!(rig.searches.snapshot("w").is_none());
        // Quit ends every search and waits for them.
        rig.start("body:plum");
        rig.searches.quit().await;
        assert_eq!(rig.searches.running(), 0);
        assert!(rig.searches.snapshot("w").is_none());
        rig.start("body:plum");
        assert!(rig.searches.snapshot("w").is_none(), "none after quit");
    }

    /// The search runs on blocking workers: the runtime's one thread keeps
    /// answering other work while 50 000 flows are searched.
    #[tokio::test(flavor = "current_thread")]
    async fn search_runs_off_the_command_loop() {
        let rig = Rig::new(StoreLimits::default());
        let body = vec![b'q'; 16];
        for i in 0..50_000 {
            add_flow(
                &rig.store,
                &format!("h{i}.test"),
                &body,
                vec![],
                &body,
                false,
            );
        }
        let t = Instant::now();
        rig.start("body:needle");
        assert!(
            t.elapsed() < Duration::from_millis(200),
            "{:?}",
            t.elapsed()
        );
        let answered = tokio::spawn(async { "answered" });
        assert_eq!(answered.await.unwrap(), "answered");
        let s = rig.snap();
        assert!(!s.done && s.checked < 50_000, "{s:?}");
        let s = rig.until(done).await;
        assert_eq!(s.total, 50_000);
    }
}
