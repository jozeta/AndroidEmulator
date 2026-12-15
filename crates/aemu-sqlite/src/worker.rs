//! A database on its own thread, so the UI never waits for SQLite.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use rusqlite::InterruptHandle;

use crate::{Database, QUERY_TIMEOUT, QueryResult, SqlError, TableInfo};

#[derive(Debug, Clone, PartialEq)]
pub enum DbRequest {
    Tables {
        ticket: u64,
    },
    Page {
        ticket: u64,
        table: String,
        order: Option<(String, bool)>,
        offset: u64,
        limit: u32,
    },
    Query {
        ticket: u64,
        sql: String,
    },
    Count {
        ticket: u64,
        table: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum DbReply {
    Tables(Result<Vec<TableInfo>, SqlError>),
    Rows(Result<QueryResult, SqlError>),
    Count(Result<u64, SqlError>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct DbResponse {
    pub ticket: u64,
    pub reply: DbReply,
}

impl DbRequest {
    pub fn ticket(&self) -> u64 {
        match self {
            DbRequest::Tables { ticket }
            | DbRequest::Page { ticket, .. }
            | DbRequest::Query { ticket, .. }
            | DbRequest::Count { ticket, .. } => *ticket,
        }
    }

    fn kind(&self) -> ReplyKind {
        match self {
            DbRequest::Tables { .. } => ReplyKind::Tables,
            DbRequest::Page { .. } | DbRequest::Query { .. } => ReplyKind::Rows,
            DbRequest::Count { .. } => ReplyKind::Count,
        }
    }
}

/// Which [`DbReply`] a request gets, so the handle can answer it itself.
#[derive(Debug, Clone, Copy)]
enum ReplyKind {
    Tables,
    Rows,
    Count,
}

/// How long the handle waits for the running request's answer before giving
/// the thread up: SQLite can't stop inside one long opcode (an `instr` over
/// huge strings in a hostile view), so the time limit alone isn't enough.
pub const ANSWER_DEADLINE: Duration = Duration::from_secs(2 * QUERY_TIMEOUT.as_secs() + 2);
/// Workers that may be given up and still running at once; past that,
/// opening another database is refused.
pub const MAX_ABANDONED: usize = 2;
/// The answer for the request that didn't stop in time (and the ones queued
/// behind it).
pub const ABANDONED_MESSAGE: &str = "The query didn't stop in time. It keeps running in the background until its current step finishes or you quit the app.";
const STOPPED_MESSAGE: &str = "This database stopped responding. Close it and open it again.";
const TOO_MANY_MESSAGE: &str = "Two databases are still busy with queries that didn't stop. Restart the app to open another one.";
/// Stack of the worker thread: SQLite's parser and deep schemas recurse.
const STACK_SIZE: usize = 8 << 20;

/// Abandoned workers whose thread is still running, for the whole app.
static ABANDONED: AtomicUsize = AtomicUsize::new(0);

type OpenFn = Box<dyn FnOnce() -> Result<Database, SqlError> + Send>;
type Handler = fn(&Database, DbRequest) -> DbResponse;

/// Settings a test can shorten or replace.
struct WorkerOptions {
    timeout: Duration,
    answer_deadline: Duration,
    abandoned: &'static AtomicUsize,
    /// Opens the database instead of `Database::open_with_timeout`.
    open: Option<OpenFn>,
    handler: Handler,
}

impl WorkerOptions {
    fn new(timeout: Duration, answer_deadline: Duration, abandoned: &'static AtomicUsize) -> Self {
        WorkerOptions {
            timeout,
            answer_deadline,
            abandoned,
            open: None,
            handler: handle,
        }
    }
}

/// What the worker thread and its handle share.
struct Shared {
    /// The open database's interrupt handle, while there is one.
    interrupt: Mutex<Option<InterruptHandle>>,
    /// When the request running now started.
    running: Mutex<Option<Instant>>,
    /// The handle was dropped or gave up: the thread stops before the next
    /// request.
    closed: AtomicBool,
    /// The handle gave the thread up; it leaves the abandoned count when it
    /// ends.
    abandoned: AtomicBool,
    abandoned_count: &'static AtomicUsize,
    /// The thread has ended (and closed the database).
    finished: Arc<AtomicBool>,
}

impl Shared {
    fn interrupt(&self) {
        if let Some(handle) = lock(&self.interrupt).as_ref() {
            handle.interrupt();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Marks the thread's end, however it ends.
struct Finished(Arc<Shared>);

impl Drop for Finished {
    fn drop(&mut self) {
        if self.0.abandoned.load(Ordering::SeqCst) {
            self.0.abandoned_count.fetch_sub(1, Ordering::SeqCst);
        }
        self.0.finished.store(true, Ordering::SeqCst);
    }
}

/// Marks the thread busy (opening the database or running a request) for
/// the answer deadline, and clears the mark when the work ends, a panic
/// included, so a dead thread is never taken for a stuck one.
struct Busy<'a>(&'a Mutex<Option<Instant>>);

impl<'a> Busy<'a> {
    fn start(running: &'a Mutex<Option<Instant>>) -> Self {
        *lock(running) = Some(Instant::now());
        Busy(running)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        *lock(self.0) = None;
    }
}

enum State {
    Running,
    /// The running request didn't answer in time; new requests are refused.
    Abandoned,
    /// No thread: every request gets this error.
    Refused(SqlError),
}

/// A [`Database`] on its own thread. Requests run in order; [`DbWorker::poll`]
/// collects the answers without waiting. A request that doesn't answer within
/// [`ANSWER_DEADLINE`] is answered with [`ABANDONED_MESSAGE`] and the worker
/// is given up (its thread is never joined). Dropping the handle stops the
/// running statement and ends the thread.
pub struct DbWorker {
    requests: mpsc::Sender<DbRequest>,
    responses: mpsc::Receiver<DbResponse>,
    /// Answers the handle gives itself.
    local: Mutex<Vec<DbResponse>>,
    /// Requests sent to the thread and not answered yet.
    pending: Mutex<VecDeque<(u64, ReplyKind)>>,
    state: Mutex<State>,
    answer_deadline: Duration,
    shared: Arc<Shared>,
}

impl DbWorker {
    /// Starts a thread that opens `path` (see [`Database::open`]); if that
    /// fails, every request is answered with the open error. Refused (every
    /// request answered with an error) while [`MAX_ABANDONED`] given-up
    /// workers are still running.
    pub fn spawn(path: PathBuf) -> DbWorker {
        Self::spawn_with_options(
            path,
            WorkerOptions::new(QUERY_TIMEOUT, ANSWER_DEADLINE, &ABANDONED),
        )
    }

    fn spawn_with_options(path: PathBuf, options: WorkerOptions) -> DbWorker {
        let (requests, request_rx) = mpsc::channel::<DbRequest>();
        let (out, responses) = mpsc::channel::<DbResponse>();
        let shared = Arc::new(Shared {
            interrupt: Mutex::new(None),
            running: Mutex::new(None),
            closed: AtomicBool::new(false),
            abandoned: AtomicBool::new(false),
            abandoned_count: options.abandoned,
            finished: Arc::new(AtomicBool::new(false)),
        });
        let state = if options.abandoned.load(Ordering::SeqCst) >= MAX_ABANDONED {
            shared.finished.store(true, Ordering::SeqCst);
            State::Refused(SqlError::Open(TOO_MANY_MESSAGE.into()))
        } else {
            let thread_shared = Arc::clone(&shared);
            let timeout = options.timeout;
            let open = options
                .open
                .unwrap_or_else(|| Box::new(move || Database::open_with_timeout(&path, timeout)));
            let handler = options.handler;
            let started = std::thread::Builder::new()
                .name("aemu-sqlite".into())
                .stack_size(STACK_SIZE)
                .spawn(move || serve(open, handler, request_rx, out, thread_shared));
            match started {
                Ok(_) => State::Running,
                Err(_) => {
                    shared.finished.store(true, Ordering::SeqCst);
                    State::Refused(SqlError::Other(
                        "The database worker couldn't start.".into(),
                    ))
                }
            }
        };
        DbWorker {
            requests,
            responses,
            local: Mutex::new(Vec::new()),
            pending: Mutex::new(VecDeque::new()),
            state: Mutex::new(state),
            answer_deadline: options.answer_deadline,
            shared,
        }
    }

    /// Queues a request; its answer carries the same ticket.
    pub fn send(&self, req: DbRequest) {
        let refusal = match &*lock(&self.state) {
            State::Running => {
                lock(&self.pending).push_back((req.ticket(), req.kind()));
                match self.requests.send(req) {
                    Ok(()) => return,
                    Err(mpsc::SendError(req)) => {
                        lock(&self.pending).retain(|(t, _)| *t != req.ticket());
                        (
                            req,
                            SqlError::Other("The database worker has stopped.".into()),
                        )
                    }
                }
            }
            State::Abandoned => (req, SqlError::Other(STOPPED_MESSAGE.into())),
            State::Refused(e) => (req, e.clone()),
        };
        let (req, err) = refusal;
        lock(&self.local).push(error_answer(req.ticket(), req.kind(), err));
    }

    /// Answers that have arrived since the last poll, in request order. Also
    /// gives the worker up when the running request is past the deadline.
    pub fn poll(&self) -> Vec<DbResponse> {
        let mut out: Vec<DbResponse> = std::mem::take(&mut *lock(&self.local));
        let mut state = lock(&self.state);
        if !matches!(*state, State::Running) {
            return out;
        }
        // Read before draining: the thread sets `finished` after its last
        // send, so once it is seen, every answer is already in the channel.
        let finished = self.shared.finished.load(Ordering::SeqCst);
        for response in self.responses.try_iter() {
            lock(&self.pending).retain(|(t, _)| *t != response.ticket);
            out.push(response);
        }
        // A thread that has ended (a panic, say) is not stuck: answer what it
        // left unanswered, and never count it as given up.
        if finished {
            let stopped = SqlError::Other("The database worker has stopped.".into());
            for (ticket, kind) in lock(&self.pending).drain(..) {
                out.push(error_answer(ticket, kind, stopped.clone()));
            }
            *state = State::Refused(stopped);
            return out;
        }
        let stuck = {
            let running = lock(&self.shared.running);
            // Marked while the thread is inside the request (it clears
            // `running` under this lock), so it sees the mark when it ends.
            let stuck = running.is_some_and(|start| start.elapsed() > self.answer_deadline);
            if stuck {
                self.shared.abandoned.store(true, Ordering::SeqCst);
                self.shared.abandoned_count.fetch_add(1, Ordering::SeqCst);
                self.shared.closed.store(true, Ordering::SeqCst);
            }
            stuck
        };
        if stuck {
            *state = State::Abandoned;
            self.shared.interrupt();
            for (ticket, kind) in lock(&self.pending).drain(..) {
                out.push(error_answer(
                    ticket,
                    kind,
                    SqlError::Other(ABANDONED_MESSAGE.into()),
                ));
            }
        }
        out
    }

    /// Stops the statement that is running now (its answer is a "cancelled"
    /// error); queued requests still run.
    pub fn cancel(&self) {
        self.shared.interrupt();
    }

    #[cfg(test)]
    fn finished_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shared.finished)
    }
}

impl Drop for DbWorker {
    fn drop(&mut self) {
        {
            // A request still running may not stop at the interrupt (one long
            // opcode): count the thread as given up until it ends, so closing
            // and opening again can't get round [`MAX_ABANDONED`]. Under the
            // `running` lock, like `poll`, so the thread's end sees the mark.
            let running = lock(&self.shared.running);
            if running.is_some() && !self.shared.abandoned.swap(true, Ordering::SeqCst) {
                self.shared.abandoned_count.fetch_add(1, Ordering::SeqCst);
            }
            self.shared.closed.store(true, Ordering::SeqCst);
        }
        self.shared.interrupt();
        // Dropping `requests` then wakes the thread, which ends.
    }
}

fn serve(
    open: OpenFn,
    handler: Handler,
    requests: mpsc::Receiver<DbRequest>,
    out: mpsc::Sender<DbResponse>,
    shared: Arc<Shared>,
) {
    let _finished = Finished(Arc::clone(&shared));
    // A schema load that never ends is given up like a stuck request.
    let db = {
        let _busy = Busy::start(&shared.running);
        open()
    };
    if let Ok(db) = &db {
        *lock(&shared.interrupt) = Some(db.interrupt_handle());
        // Dropped before the first statement: a drop that raced the open
        // would otherwise find no handle to interrupt.
        if shared.closed.load(Ordering::SeqCst) {
            *lock(&shared.interrupt) = None;
            return;
        }
    }
    while let Ok(req) = requests.recv() {
        if shared.closed.load(Ordering::SeqCst) {
            break;
        }
        let response = {
            let _busy = Busy::start(&shared.running);
            match &db {
                Ok(db) => handler(db, req),
                Err(e) => error_answer(req.ticket(), req.kind(), e.clone()),
            }
        };
        if shared.closed.load(Ordering::SeqCst) || out.send(response).is_err() {
            break;
        }
    }
    // Forget the handle before the database closes.
    *lock(&shared.interrupt) = None;
}

fn handle(db: &Database, req: DbRequest) -> DbResponse {
    let ticket = req.ticket();
    let reply = match req {
        DbRequest::Tables { .. } => DbReply::Tables(db.tables()),
        DbRequest::Page {
            table,
            order,
            offset,
            limit,
            ..
        } => DbReply::Rows(db.page(
            &table,
            order.as_ref().map(|(c, desc)| (c.as_str(), *desc)),
            offset,
            limit,
        )),
        DbRequest::Query { sql, .. } => DbReply::Rows(db.query(&sql)),
        DbRequest::Count { table, .. } => DbReply::Count(db.count(&table)),
    };
    DbResponse { ticket, reply }
}

fn error_answer(ticket: u64, kind: ReplyKind, err: SqlError) -> DbResponse {
    let reply = match kind {
        ReplyKind::Tables => DbReply::Tables(Err(err)),
        ReplyKind::Rows => DbReply::Rows(Err(err)),
        ReplyKind::Count => DbReply::Count(Err(err)),
    };
    DbResponse { ticket, reply }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    const RUNAWAY: &str = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 1000000000000) SELECT count(*) FROM c";

    fn sample(dir: &Path) -> PathBuf {
        let path = dir.join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE t(a); INSERT INTO t VALUES (1),(2);")
            .unwrap();
        path
    }

    fn wait_for(worker: &DbWorker, n: usize, limit: Duration) -> Vec<DbResponse> {
        let start = Instant::now();
        let mut got = Vec::new();
        while got.len() < n && start.elapsed() < limit {
            got.extend(worker.poll());
            std::thread::sleep(Duration::from_millis(5));
        }
        got
    }

    #[test]
    fn worker_results_carry_their_ticket() {
        let dir = tempfile::tempdir().unwrap();
        let worker = DbWorker::spawn(sample(dir.path()));
        worker.send(DbRequest::Tables { ticket: 7 });
        worker.send(DbRequest::Query {
            ticket: 9,
            sql: "SELECT a FROM t".into(),
        });
        worker.send(DbRequest::Count {
            ticket: 11,
            table: "t".into(),
        });
        worker.send(DbRequest::Page {
            ticket: 12,
            table: "t".into(),
            order: Some(("a".into(), true)),
            offset: 0,
            limit: 1,
        });
        let got = wait_for(&worker, 4, Duration::from_secs(5));
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(
            matches!(&got[0], DbResponse { ticket: 7, reply: DbReply::Tables(Ok(t)) } if t.len() == 1)
        );
        assert!(
            matches!(&got[1], DbResponse { ticket: 9, reply: DbReply::Rows(Ok(r)) } if r.rows.len() == 2)
        );
        assert_eq!(
            got[2],
            DbResponse {
                ticket: 11,
                reply: DbReply::Count(Ok(2))
            }
        );
        assert!(
            matches!(&got[3], DbResponse { ticket: 12, reply: DbReply::Rows(Ok(r)) } if r.rows == vec![vec![crate::Cell::Int(2)]])
        );
    }

    #[test]
    fn worker_open_failure_answers_every_request() {
        let dir = tempfile::tempdir().unwrap();
        let worker = DbWorker::spawn(dir.path().join("missing.db"));
        worker.send(DbRequest::Tables { ticket: 1 });
        worker.send(DbRequest::Count {
            ticket: 2,
            table: "t".into(),
        });
        let got = wait_for(&worker, 2, Duration::from_secs(5));
        assert!(matches!(
            &got[..],
            [
                DbResponse {
                    ticket: 1,
                    reply: DbReply::Tables(Err(SqlError::Open(_)))
                },
                DbResponse {
                    ticket: 2,
                    reply: DbReply::Count(Err(SqlError::Open(_)))
                }
            ]
        ));
    }

    #[test]
    fn worker_cancel_interrupts_a_long_query() {
        let dir = tempfile::tempdir().unwrap();
        let worker = DbWorker::spawn(sample(dir.path()));
        worker.send(DbRequest::Query {
            ticket: 3,
            sql: RUNAWAY.into(),
        });
        std::thread::sleep(Duration::from_millis(200));
        let start = Instant::now();
        worker.cancel();
        let got = wait_for(&worker, 1, Duration::from_secs(4));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "stopped by cancel, not by the 5 s limit"
        );
        assert!(
            matches!(
                &got[..],
                [DbResponse {
                    ticket: 3,
                    reply: DbReply::Rows(Err(SqlError::Other(_)))
                }]
            ),
            "{got:?}"
        );
        // The worker keeps serving after a cancel.
        worker.send(DbRequest::Count {
            ticket: 4,
            table: "t".into(),
        });
        let got = wait_for(&worker, 1, Duration::from_secs(5));
        assert_eq!(
            got,
            vec![DbResponse {
                ticket: 4,
                reply: DbReply::Count(Ok(2))
            }]
        );
    }

    #[test]
    fn dropping_the_worker_ends_its_thread() {
        let dir = tempfile::tempdir().unwrap();
        let worker = DbWorker::spawn(sample(dir.path()));
        let done = worker.finished_flag();
        worker.send(DbRequest::Query {
            ticket: 1,
            sql: RUNAWAY.into(),
        });
        std::thread::sleep(Duration::from_millis(100));
        drop(worker);
        let start = Instant::now();
        while !done.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(done.load(Ordering::SeqCst));
    }

    fn counter(start: usize) -> &'static AtomicUsize {
        Box::leak(Box::new(AtomicUsize::new(start)))
    }

    #[test]
    fn answer_deadline_matches_the_ruling() {
        assert_eq!(
            ANSWER_DEADLINE,
            2 * crate::QUERY_TIMEOUT + Duration::from_secs(2)
        );
        assert_eq!(MAX_ABANDONED, 2);
    }

    /// The reviewer's probe: one `instr` opcode over 1.6 M characters runs
    /// about 11 s and never reaches the progress handler.
    #[test]
    fn a_query_that_does_not_stop_is_abandoned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("slow.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE t(a); INSERT INTO t VALUES(1);
             CREATE VIEW top AS SELECT instr(printf('%.*c', 1600000, 'a'),
               printf('%.*c', 800000, 'a') || 'b') AS x FROM t;",
        )
        .unwrap();
        drop(conn);
        let abandoned = counter(0);
        let worker = DbWorker::spawn_with_options(
            path,
            WorkerOptions::new(
                Duration::from_millis(300),
                Duration::from_secs(1),
                abandoned,
            ),
        );
        worker.send(DbRequest::Query {
            ticket: 5,
            sql: "SELECT * FROM top".into(),
        });
        worker.send(DbRequest::Count {
            ticket: 6,
            table: "t".into(),
        });
        let start = Instant::now();
        let got = wait_for(&worker, 2, Duration::from_secs(5));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
        let gave_up = SqlError::Other(ABANDONED_MESSAGE.into());
        assert_eq!(
            got,
            vec![
                DbResponse {
                    ticket: 5,
                    reply: DbReply::Rows(Err(gave_up.clone()))
                },
                DbResponse {
                    ticket: 6,
                    reply: DbReply::Count(Err(gave_up))
                },
            ]
        );
        assert_eq!(abandoned.load(Ordering::SeqCst), 1);
        // The database refuses new requests until it is opened again.
        worker.send(DbRequest::Tables { ticket: 7 });
        let got = wait_for(&worker, 1, Duration::from_secs(1));
        assert!(
            matches!(
                &got[..],
                [DbResponse {
                    ticket: 7,
                    reply: DbReply::Tables(Err(SqlError::Other(_)))
                }]
            ),
            "{got:?}"
        );
    }

    #[test]
    fn a_handler_panic_never_consumes_an_abandoned_slot() {
        let dir = tempfile::tempdir().unwrap();
        let abandoned = counter(0);
        let mut options = WorkerOptions::new(
            Duration::from_millis(300),
            Duration::from_millis(200),
            abandoned,
        );
        options.handler = |_, _| panic!("handler failed (deliberate, test)");
        let worker = DbWorker::spawn_with_options(sample(dir.path()), options);
        let done = worker.finished_flag();
        worker.send(DbRequest::Tables { ticket: 1 });
        // Well past the answer deadline, with the thread already gone.
        let start = Instant::now();
        while !done.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(500));
        let got = wait_for(&worker, 1, Duration::from_secs(2));
        assert_eq!(abandoned.load(Ordering::SeqCst), 0);
        assert!(
            matches!(&got[..], [DbResponse { ticket: 1, reply: DbReply::Tables(Err(SqlError::Other(m))) }] if m != ABANDONED_MESSAGE),
            "{got:?}"
        );
        assert!(worker.poll().is_empty());
        assert_eq!(abandoned.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_stuck_open_is_abandoned_and_counted() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let abandoned = counter(0);
        let mut options = WorkerOptions::new(
            Duration::from_millis(300),
            Duration::from_millis(300),
            abandoned,
        );
        options.open = Some(Box::new(move || {
            std::thread::sleep(Duration::from_millis(2_000));
            Database::open(&path)
        }));
        let worker = DbWorker::spawn_with_options(PathBuf::new(), options);
        let done = worker.finished_flag();
        worker.send(DbRequest::Tables { ticket: 1 });
        let got = wait_for(&worker, 1, Duration::from_millis(1_200));
        assert_eq!(
            got,
            vec![DbResponse {
                ticket: 1,
                reply: DbReply::Tables(Err(SqlError::Other(ABANDONED_MESSAGE.into())))
            }]
        );
        assert_eq!(abandoned.load(Ordering::SeqCst), 1);
        // Once the open returns the thread sees it was given up and ends,
        // leaving the count.
        let start = Instant::now();
        while !done.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(4) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(done.load(Ordering::SeqCst));
        assert_eq!(abandoned.load(Ordering::SeqCst), 0);
    }

    /// Closing a database while a request runs leaves a thread that may not
    /// stop soon: it counts as given up until it ends, so closing and opening
    /// again can't get round the cap.
    #[test]
    fn dropping_during_a_request_counts_until_the_thread_ends() {
        let dir = tempfile::tempdir().unwrap();
        let abandoned = counter(1);
        let mut options = WorkerOptions::new(
            Duration::from_millis(300),
            Duration::from_secs(30),
            abandoned,
        );
        options.handler = |db, req| {
            std::thread::sleep(Duration::from_millis(1_000));
            handle(db, req)
        };
        let path = sample(dir.path());
        let worker = DbWorker::spawn_with_options(path.clone(), options);
        let done = worker.finished_flag();
        worker.send(DbRequest::Tables { ticket: 1 });
        let start = Instant::now();
        while lock(&worker.shared.running).is_none() && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(worker);
        assert_eq!(abandoned.load(Ordering::SeqCst), 2);
        let next = DbWorker::spawn_with_options(
            path,
            WorkerOptions::new(
                Duration::from_millis(300),
                Duration::from_secs(1),
                abandoned,
            ),
        );
        next.send(DbRequest::Tables { ticket: 2 });
        let got = wait_for(&next, 1, Duration::from_secs(2));
        assert!(
            matches!(
                &got[..],
                [DbResponse {
                    ticket: 2,
                    reply: DbReply::Tables(Err(SqlError::Open(_)))
                }]
            ),
            "{got:?}"
        );
        let start = Instant::now();
        while !done.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(4) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(done.load(Ordering::SeqCst));
        assert_eq!(abandoned.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn too_many_abandoned_workers_refuse_to_open() {
        let dir = tempfile::tempdir().unwrap();
        let worker = DbWorker::spawn_with_options(
            sample(dir.path()),
            WorkerOptions::new(
                Duration::from_millis(300),
                Duration::from_secs(1),
                counter(MAX_ABANDONED),
            ),
        );
        worker.send(DbRequest::Tables { ticket: 1 });
        let got = wait_for(&worker, 1, Duration::from_secs(2));
        assert!(
            matches!(
                &got[..],
                [DbResponse {
                    ticket: 1,
                    reply: DbReply::Tables(Err(SqlError::Open(_)))
                }]
            ),
            "{got:?}"
        );
    }
}
