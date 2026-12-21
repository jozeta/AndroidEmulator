//! A database on its own thread, so the UI never waits for SQLite.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

use rusqlite::InterruptHandle;

use crate::replay::{RebuildHooks, rebuild};
use crate::{
    BROWSE_ONLY, Change, CheckResult, Database, DbInfo, FullValue, GridEdit, MAINT_TIMEOUT,
    QUERY_TIMEOUT, QueryResult, RebuildOutcome, RowKey, RowsPage, RowsQuery, SEARCH_TOTAL_LIMIT,
    SavePrep, SchemaObject, SearchOutcome, SearchSpec, SecretCheck, SqlError, SqlOutcome,
    TableInfo, TableStructure,
};

/// The files of an edit copy: the working database, the pristine baseline
/// it was copied from, and the folder of stored change values.
#[derive(Clone, PartialEq, Eq)]
pub struct EditPaths {
    pub work: PathBuf,
    pub baseline: PathBuf,
    pub values: PathBuf,
}

impl fmt::Debug for EditPaths {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = |p: &Path| p.as_os_str().len();
        f.debug_struct("EditPaths")
            .field("work_len", &len(&self.work))
            .field("baseline_len", &len(&self.baseline))
            .field("values_len", &len(&self.values))
            .finish()
    }
}

/// Free bytes on the disk holding a path.
pub type FreeSpace = fn(&Path) -> std::io::Result<u64>;

/// A request to the worker. `Debug` shows lengths only, never SQL, names,
/// keys, values or paths.
// A search's secret rule is a function pointer: requests compare it by
// address, which only tests do.
#[allow(unpredictable_function_pointer_comparisons)]
#[derive(Clone, PartialEq)]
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
    Schema {
        ticket: u64,
        count_rows: bool,
    },
    Structure {
        ticket: u64,
        table: String,
    },
    Info {
        ticket: u64,
    },
    QuickCheck {
        ticket: u64,
    },
    SetForeignKeys {
        ticket: u64,
        on: bool,
    },
    Rows {
        ticket: u64,
        query: RowsQuery,
    },
    Cell {
        ticket: u64,
        table: String,
        key: RowKey,
        column: String,
    },
    CellToFile {
        ticket: u64,
        table: String,
        key: RowKey,
        column: String,
        dest: PathBuf,
    },
    /// A grid edit; values it keeps go to the edit copy's `values` folder.
    Apply {
        ticket: u64,
        edit: GridEdit,
    },
    /// One statement from the SQL box.
    Execute {
        ticket: u64,
        sql: String,
    },
    /// Export database: the copy, checkpointed, to a new file `dest`.
    Snapshot {
        ticket: u64,
        dest: PathBuf,
    },
    /// Search all tables; [`DbWorker::cancel`] stops it, and it still
    /// answers once, with what it found.
    Search {
        ticket: u64,
        spec: SearchSpec,
        /// The caller's secret rule, run around each match.
        secret: SecretCheck,
    },
    /// The offset of the row `key` in `table` (exact name), for a jump.
    Locate {
        ticket: u64,
        table: String,
        key: RowKey,
    },
    /// Undo: rebuild the edit copy from its baseline with these changes
    /// (all kept changes but the undone ones), swapped in only when every
    /// one replays as it ran.
    Rebuild {
        ticket: u64,
        changes: Vec<Change>,
    },
    /// Make the edit copy ready to write back ([`Database::prepare_save`]).
    PrepareSave {
        ticket: u64,
    },
}

impl fmt::Debug for DbRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = |p: &Path| p.as_os_str().len();
        match self {
            DbRequest::Tables { ticket } => write!(f, "Tables {{ ticket: {ticket} }}"),
            DbRequest::Page {
                ticket,
                table,
                order,
                offset,
                limit,
            } => f
                .debug_struct("Page")
                .field("ticket", ticket)
                .field("table_len", &table.len())
                .field("order", &order.as_ref().map(|(c, desc)| (c.len(), *desc)))
                .field("offset", offset)
                .field("limit", limit)
                .finish(),
            DbRequest::Query { ticket, sql } => {
                write!(f, "Query {{ ticket: {ticket}, sql_len: {} }}", sql.len())
            }
            DbRequest::Count { ticket, table } => {
                write!(
                    f,
                    "Count {{ ticket: {ticket}, table_len: {} }}",
                    table.len()
                )
            }
            DbRequest::Schema { ticket, count_rows } => {
                write!(f, "Schema {{ ticket: {ticket}, count_rows: {count_rows} }}")
            }
            DbRequest::Structure { ticket, table } => write!(
                f,
                "Structure {{ ticket: {ticket}, table_len: {} }}",
                table.len()
            ),
            DbRequest::Info { ticket } => write!(f, "Info {{ ticket: {ticket} }}"),
            DbRequest::QuickCheck { ticket } => write!(f, "QuickCheck {{ ticket: {ticket} }}"),
            DbRequest::SetForeignKeys { ticket, on } => {
                write!(f, "SetForeignKeys {{ ticket: {ticket}, on: {on} }}")
            }
            DbRequest::Rows { ticket, query } => f
                .debug_struct("Rows")
                .field("ticket", ticket)
                .field("query", query)
                .finish(),
            DbRequest::Cell {
                ticket,
                table,
                key,
                column,
            } => f
                .debug_struct("Cell")
                .field("ticket", ticket)
                .field("table_len", &table.len())
                .field("key", key)
                .field("column_len", &column.len())
                .finish(),
            DbRequest::CellToFile {
                ticket,
                table,
                key,
                column,
                dest,
            } => f
                .debug_struct("CellToFile")
                .field("ticket", ticket)
                .field("table_len", &table.len())
                .field("key", key)
                .field("column_len", &column.len())
                .field("dest_len", &len(dest))
                .finish(),
            DbRequest::Apply { ticket, edit } => f
                .debug_struct("Apply")
                .field("ticket", ticket)
                .field("edit", edit)
                .finish(),
            DbRequest::Execute { ticket, sql } => {
                write!(f, "Execute {{ ticket: {ticket}, sql_len: {} }}", sql.len())
            }
            DbRequest::Snapshot { ticket, dest } => write!(
                f,
                "Snapshot {{ ticket: {ticket}, dest_len: {} }}",
                len(dest)
            ),
            DbRequest::Search { ticket, spec, .. } => f
                .debug_struct("Search")
                .field("ticket", ticket)
                .field("spec", spec)
                .finish(),
            DbRequest::Locate { ticket, table, key } => f
                .debug_struct("Locate")
                .field("ticket", ticket)
                .field("table_len", &table.len())
                .field("key", key)
                .finish(),
            DbRequest::Rebuild { ticket, changes } => write!(
                f,
                "Rebuild {{ ticket: {ticket}, changes: {} }}",
                changes.len()
            ),
            DbRequest::PrepareSave { ticket } => write!(f, "PrepareSave {{ ticket: {ticket} }}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DbReply {
    Tables(Result<Vec<TableInfo>, SqlError>),
    Rows(Result<QueryResult, SqlError>),
    Count(Result<u64, SqlError>),
    Schema(Result<Vec<SchemaObject>, SqlError>),
    Structure(Result<TableStructure, SqlError>),
    Info(Result<DbInfo, SqlError>),
    Check(Result<CheckResult, SqlError>),
    Done(Result<(), SqlError>),
    RowsPage(Result<RowsPage, SqlError>),
    Cell(Result<FullValue, SqlError>),
    /// Bytes written by `CellToFile` or `Snapshot`.
    Written(Result<u64, SqlError>),
    Changed(Result<Change, SqlError>),
    Executed(Result<SqlOutcome, SqlError>),
    Search(Result<SearchOutcome, SqlError>),
    Located(Result<u64, SqlError>),
    Rebuilt(Result<RebuildOutcome, SqlError>),
    Prepared(Result<SavePrep, SqlError>),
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
            | DbRequest::Count { ticket, .. }
            | DbRequest::Schema { ticket, .. }
            | DbRequest::Structure { ticket, .. }
            | DbRequest::Info { ticket }
            | DbRequest::QuickCheck { ticket }
            | DbRequest::SetForeignKeys { ticket, .. }
            | DbRequest::Rows { ticket, .. }
            | DbRequest::Cell { ticket, .. }
            | DbRequest::CellToFile { ticket, .. }
            | DbRequest::Apply { ticket, .. }
            | DbRequest::Execute { ticket, .. }
            | DbRequest::Snapshot { ticket, .. }
            | DbRequest::Search { ticket, .. }
            | DbRequest::Locate { ticket, .. }
            | DbRequest::Rebuild { ticket, .. }
            | DbRequest::PrepareSave { ticket } => *ticket,
        }
    }

    /// How long the handle waits for this request's answer before giving
    /// the worker up: [`ANSWER_DEADLINE`], or twice the maintenance limit
    /// and 2 s for a check, a snapshot, Undo's rebuild or the save
    /// preparation, which run under [`MAINT_TIMEOUT`],
    /// or the search's total limit, two query limits and 2 s for a search.
    pub fn answer_deadline(&self) -> Duration {
        match self {
            DbRequest::QuickCheck { .. }
            | DbRequest::Snapshot { .. }
            | DbRequest::Rebuild { .. }
            | DbRequest::PrepareSave { .. } => 2 * MAINT_TIMEOUT + Duration::from_secs(2),
            DbRequest::Search { .. } => {
                SEARCH_TOTAL_LIMIT + 2 * QUERY_TIMEOUT + Duration::from_secs(2)
            }
            _ => ANSWER_DEADLINE,
        }
    }

    fn kind(&self) -> ReplyKind {
        match self {
            DbRequest::Tables { .. } => ReplyKind::Tables,
            DbRequest::Page { .. } | DbRequest::Query { .. } => ReplyKind::Rows,
            DbRequest::Count { .. } => ReplyKind::Count,
            DbRequest::Schema { .. } => ReplyKind::Schema,
            DbRequest::Structure { .. } => ReplyKind::Structure,
            DbRequest::Info { .. } => ReplyKind::Info,
            DbRequest::QuickCheck { .. } => ReplyKind::Check,
            DbRequest::SetForeignKeys { .. } => ReplyKind::Done,
            DbRequest::Rows { .. } => ReplyKind::RowsPage,
            DbRequest::Cell { .. } => ReplyKind::Cell,
            DbRequest::CellToFile { .. } | DbRequest::Snapshot { .. } => ReplyKind::Written,
            DbRequest::Apply { .. } => ReplyKind::Changed,
            DbRequest::Execute { .. } => ReplyKind::Executed,
            DbRequest::Search { .. } => ReplyKind::Search,
            DbRequest::Locate { .. } => ReplyKind::Located,
            DbRequest::Rebuild { .. } => ReplyKind::Rebuilt,
            DbRequest::PrepareSave { .. } => ReplyKind::Prepared,
        }
    }
}

/// Which [`DbReply`] a request gets, so the handle can answer it itself.
#[derive(Debug, Clone, Copy)]
enum ReplyKind {
    Tables,
    Rows,
    Count,
    Schema,
    Structure,
    Info,
    Check,
    Done,
    RowsPage,
    Cell,
    Written,
    Changed,
    Executed,
    Search,
    Located,
    Rebuilt,
    Prepared,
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
/// The answer for every request sent after the worker was given up.
pub const STOPPED_MESSAGE: &str = "This database stopped responding. Close it and open it again.";
/// The answer for requests left when the worker's thread ended (a panic).
pub const WORKER_STOPPED: &str = "The database worker has stopped.";
const TOO_MANY_MESSAGE: &str = "Wait a moment or restart the app.";
/// Stack of the worker thread: SQLite's parser and deep schemas recurse.
const STACK_SIZE: usize = 8 << 20;

/// Abandoned workers whose thread is still running, for the whole app.
static ABANDONED: AtomicUsize = AtomicUsize::new(0);

type OpenFn = Box<dyn FnOnce() -> Result<Database, SqlError> + Send>;
type Handler = fn(&Database, &Path, DbRequest) -> DbResponse;

/// Settings a test can shorten or replace.
struct WorkerOptions {
    timeout: Duration,
    /// The wait for an [`ANSWER_DEADLINE`] request; a request with a longer
    /// [`DbRequest::answer_deadline`] gets the difference on top.
    answer_deadline: Duration,
    abandoned: &'static AtomicUsize,
    /// Opens the database instead of `Database::open_with_timeout`.
    open: Option<OpenFn>,
    handler: Handler,
    /// The edit copy's files, for an edit worker.
    edit: Option<EditContext>,
    /// The search's total time limit ([`SEARCH_TOTAL_LIMIT`]).
    search_total: Duration,
}

/// What an edit worker keeps beside its database: the copy's files and how
/// to ask for free disk space (Undo's rebuild uses both).
struct EditContext {
    paths: EditPaths,
    free_space: FreeSpace,
}

impl WorkerOptions {
    fn new(timeout: Duration, answer_deadline: Duration, abandoned: &'static AtomicUsize) -> Self {
        WorkerOptions {
            timeout,
            answer_deadline,
            abandoned,
            open: None,
            handler: handle,
            edit: None,
            search_total: SEARCH_TOTAL_LIMIT,
        }
    }
}

/// What the worker thread and its handle share.
struct Shared {
    /// The open database's interrupt handle, while there is one.
    interrupt: Mutex<Option<InterruptHandle>>,
    /// The open database's search stop flag, set with every interrupt so a
    /// search ends between statements too.
    stop: Mutex<Option<Arc<AtomicBool>>>,
    /// The search running now, and searches cancelled before they started.
    searches: Mutex<SearchCancels>,
    /// When the request running now started, and how long its answer may
    /// take.
    running: Mutex<Option<(Instant, Duration)>>,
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
        if let Some(stop) = lock(&self.stop).as_ref() {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(handle) = lock(&self.interrupt).as_ref() {
            handle.interrupt();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Per-ticket search cancels ([`DbWorker::cancel_search`]).
#[derive(Default)]
struct SearchCancels {
    /// The ticket of the search running now.
    running: Option<u64>,
    /// Queued searches cancelled before they started.
    early: HashSet<u64>,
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
struct Busy<'a>(&'a Mutex<Option<(Instant, Duration)>>);

impl<'a> Busy<'a> {
    fn start(running: &'a Mutex<Option<(Instant, Duration)>>, deadline: Duration) -> Self {
        *lock(running) = Some((Instant::now(), deadline));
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
/// its [`DbRequest::answer_deadline`] is answered with [`ABANDONED_MESSAGE`]
/// and the worker is given up (its thread is never joined). Dropping the
/// handle stops the running statement and ends the thread.
pub struct DbWorker {
    requests: mpsc::Sender<DbRequest>,
    responses: mpsc::Receiver<DbResponse>,
    /// Answers the handle gives itself.
    local: Mutex<Vec<DbResponse>>,
    /// Requests sent to the thread and not answered yet.
    pending: Mutex<VecDeque<(u64, ReplyKind)>>,
    state: Mutex<State>,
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

    /// Starts a thread that opens the edit copy `paths.work` with
    /// [`Database::open_edit`]; otherwise as [`DbWorker::spawn`].
    /// `free_space` tells the free bytes of a disk (for Undo's rebuild).
    pub fn spawn_edit(paths: EditPaths, free_space: FreeSpace) -> DbWorker {
        let mut options = WorkerOptions::new(QUERY_TIMEOUT, ANSWER_DEADLINE, &ABANDONED);
        let work = paths.work.clone();
        options.open = Some(Box::new(move || Database::open_edit(&work, QUERY_TIMEOUT)));
        options.edit = Some(EditContext { paths, free_space });
        Self::spawn_with_options(PathBuf::new(), options)
    }

    fn spawn_with_options(path: PathBuf, options: WorkerOptions) -> DbWorker {
        let (requests, request_rx) = mpsc::channel::<DbRequest>();
        let (out, responses) = mpsc::channel::<DbResponse>();
        let shared = Arc::new(Shared {
            interrupt: Mutex::new(None),
            stop: Mutex::new(None),
            searches: Mutex::new(SearchCancels::default()),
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
            let edit = options.edit;
            let search_total = options.search_total;
            let open: OpenFn = Box::new(move || {
                open().map(|mut db| {
                    db.search_total = search_total;
                    db
                })
            });
            let base = options.answer_deadline;
            let started = std::thread::Builder::new()
                .name("aemu-sqlite".into())
                .stack_size(STACK_SIZE)
                .spawn(move || serve(open, handler, edit, base, request_rx, out, thread_shared));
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
                        (req, SqlError::Other(WORKER_STOPPED.into()))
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
            let stopped = SqlError::Other(WORKER_STOPPED.into());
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
            let stuck = running.is_some_and(|(start, limit)| start.elapsed() > limit);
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
    /// error; a search answers with what it found and `stopped`); queued
    /// requests still run.
    pub fn cancel(&self) {
        self.shared.interrupt();
    }

    /// Stops the search with this ticket: at once if it runs, or as soon as
    /// it starts if it is still queued (it then answers `stopped` with no
    /// hits). Never stops any other request.
    pub fn cancel_search(&self, ticket: u64) {
        let mut searches = lock(&self.shared.searches);
        if searches.running == Some(ticket) {
            // Under the lock: the thread clears `running` under it before
            // the next request starts, so this reaches only this search.
            self.shared.interrupt();
            return;
        }
        let pending = lock(&self.pending);
        let queued = |t: &u64| pending.iter().any(|(p, _)| p == t);
        // Marks for tickets no longer queued are dropped, so they stay few.
        searches.early.retain(|t| queued(t));
        if queued(&ticket) {
            searches.early.insert(ticket);
        }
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
    edit: Option<EditContext>,
    base_deadline: Duration,
    requests: mpsc::Receiver<DbRequest>,
    out: mpsc::Sender<DbResponse>,
    shared: Arc<Shared>,
) {
    let _finished = Finished(Arc::clone(&shared));
    let values = edit
        .as_ref()
        .map(|e| e.paths.values.clone())
        .unwrap_or_default();
    // A schema load that never ends is given up like a stuck request.
    let mut db = {
        let _busy = Busy::start(&shared.running, base_deadline);
        open()
    };
    if let Ok(db) = &db {
        *lock(&shared.stop) = Some(Arc::clone(&db.search_stop));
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
        let deadline = base_deadline + req.answer_deadline().saturating_sub(ANSWER_DEADLINE);
        // A cancel stops the request running when it lands; one left from
        // before this request doesn't stop it. Cleared before the request is
        // marked running, so a cancel seen while it runs always sticks.
        if let Ok(db) = &db {
            db.search_stop.store(false, Ordering::SeqCst);
        }
        let ticket = req.ticket();
        let is_search = matches!(req, DbRequest::Search { .. });
        let cancelled_early = {
            let mut searches = lock(&shared.searches);
            searches.running = is_search.then_some(ticket);
            searches.early.remove(&ticket)
        };
        let response = {
            let _busy = Busy::start(&shared.running, deadline);
            if let DbRequest::Rebuild { changes, .. } = &req {
                let reply = match &edit {
                    Some(edit) => rebuild_in_place(&mut db, edit, changes, &shared),
                    None => Err(SqlError::Denied(BROWSE_ONLY.into())),
                };
                DbResponse {
                    ticket,
                    reply: DbReply::Rebuilt(reply),
                }
            } else {
                match &db {
                    // Cancelled while queued: it ends at once, with nothing found.
                    Ok(_) if is_search && cancelled_early => DbResponse {
                        ticket,
                        reply: DbReply::Search(Ok(SearchOutcome {
                            stopped: true,
                            ..SearchOutcome::default()
                        })),
                    },
                    Ok(db) => handler(db, &values, req),
                    Err(e) => error_answer(ticket, req.kind(), e.clone()),
                }
            }
        };
        lock(&shared.searches).running = None;
        if shared.closed.load(Ordering::SeqCst) || out.send(response).is_err() {
            break;
        }
    }
    // Forget the handle before the database closes.
    *lock(&shared.interrupt) = None;
    *lock(&shared.stop) = None;
}

/// Undo's rebuild on the worker's thread: the database running now (the
/// scratch copy while it replays) is the one a cancel or a drop stops, and
/// `db` becomes the reopened copy once it is swapped in.
fn rebuild_in_place(
    db: &mut Result<Database, SqlError>,
    edit: &EditContext,
    changes: &[Change],
    shared: &Shared,
) -> Result<RebuildOutcome, SqlError> {
    let attach = |running: Option<&Database>| {
        *lock(&shared.interrupt) = running.map(Database::interrupt_handle);
        *lock(&shared.stop) = running.map(|d| Arc::clone(&d.search_stop));
    };
    let closed = || shared.closed.load(Ordering::SeqCst);
    let hooks = RebuildHooks {
        attach: &attach,
        closed: &closed,
    };
    rebuild(db, &edit.paths, edit.free_space, changes, &hooks)
}

/// Answers one request; `values` is the edit copy's folder of kept change
/// values (empty for a read-only worker, whose edits are refused).
fn handle(db: &Database, values: &Path, req: DbRequest) -> DbResponse {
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
        DbRequest::Schema { count_rows, .. } => DbReply::Schema(db.schema(count_rows)),
        DbRequest::Structure { table, .. } => DbReply::Structure(db.structure(&table)),
        DbRequest::Info { .. } => DbReply::Info(db.info()),
        DbRequest::QuickCheck { .. } => DbReply::Check(db.quick_check()),
        DbRequest::SetForeignKeys { on, .. } => DbReply::Done(db.set_foreign_keys(on)),
        DbRequest::Rows { query, .. } => DbReply::RowsPage(db.rows(&query)),
        DbRequest::Cell {
            table, key, column, ..
        } => DbReply::Cell(db.cell(&table, &key, &column)),
        DbRequest::CellToFile {
            table,
            key,
            column,
            dest,
            ..
        } => DbReply::Written(db.cell_to_file(&table, &key, &column, &dest)),
        DbRequest::Apply { edit, .. } => DbReply::Changed(db.apply(edit, values)),
        DbRequest::Execute { sql, .. } => DbReply::Executed(db.execute(&sql, values)),
        DbRequest::Snapshot { dest, .. } => DbReply::Written(db.snapshot_to(&dest)),
        DbRequest::Search { spec, secret, .. } => {
            DbReply::Search(db.search(&spec, &db.search_stop, secret))
        }
        DbRequest::Locate { table, key, .. } => DbReply::Located(db.locate(&table, &key)),
        // Never reached: `serve` answers Rebuild itself, since it replaces
        // the database a handler only borrows.
        DbRequest::Rebuild { .. } => {
            DbReply::Rebuilt(Err(SqlError::Other("Undo isn't available here.".into())))
        }
        DbRequest::PrepareSave { .. } => DbReply::Prepared(db.prepare_save()),
    };
    DbResponse { ticket, reply }
}

fn error_answer(ticket: u64, kind: ReplyKind, err: SqlError) -> DbResponse {
    let reply = match kind {
        ReplyKind::Tables => DbReply::Tables(Err(err)),
        ReplyKind::Rows => DbReply::Rows(Err(err)),
        ReplyKind::Count => DbReply::Count(Err(err)),
        ReplyKind::Schema => DbReply::Schema(Err(err)),
        ReplyKind::Structure => DbReply::Structure(Err(err)),
        ReplyKind::Info => DbReply::Info(Err(err)),
        ReplyKind::Check => DbReply::Check(Err(err)),
        ReplyKind::Done => DbReply::Done(Err(err)),
        ReplyKind::RowsPage => DbReply::RowsPage(Err(err)),
        ReplyKind::Cell => DbReply::Cell(Err(err)),
        ReplyKind::Written => DbReply::Written(Err(err)),
        ReplyKind::Changed => DbReply::Changed(Err(err)),
        ReplyKind::Executed => DbReply::Executed(Err(err)),
        ReplyKind::Search => DbReply::Search(Err(err)),
        ReplyKind::Located => DbReply::Located(Err(err)),
        ReplyKind::Rebuilt => DbReply::Rebuilt(Err(err)),
        ReplyKind::Prepared => DbReply::Prepared(Err(err)),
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
        options.handler = |_, _, _| panic!("handler failed (deliberate, test)");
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
        options.handler = |db, values, req| {
            std::thread::sleep(Duration::from_millis(1_000));
            handle(db, values, req)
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
    fn edit_worker_answers_schema_structure_info_and_checks() {
        let dir = tempfile::tempdir().unwrap();
        let work = sample(dir.path());
        let paths = EditPaths {
            work: work.clone(),
            baseline: dir.path().join("base.db"),
            values: dir.path().join("values"),
        };
        assert!(!format!("{paths:?}").contains("app.db"));
        let worker = DbWorker::spawn_edit(paths, |_| Ok(u64::MAX));
        worker.send(DbRequest::Schema {
            ticket: 1,
            count_rows: true,
        });
        worker.send(DbRequest::Structure {
            ticket: 2,
            table: "t".into(),
        });
        worker.send(DbRequest::Info { ticket: 3 });
        worker.send(DbRequest::QuickCheck { ticket: 4 });
        worker.send(DbRequest::SetForeignKeys {
            ticket: 5,
            on: true,
        });
        worker.send(DbRequest::Execute {
            ticket: 6,
            sql: "UPDATE t SET a = a + 10".into(),
        });
        // Query only reads, even on an edit copy.
        worker.send(DbRequest::Query {
            ticket: 7,
            sql: "UPDATE t SET a = a + 100".into(),
        });
        let got = wait_for(&worker, 7, Duration::from_secs(5));
        assert_eq!(got.len(), 7, "{got:?}");
        assert_eq!(
            got[6],
            DbResponse {
                ticket: 7,
                reply: DbReply::Rows(Err(SqlError::Denied(crate::USE_RUN.into())))
            }
        );
        assert!(
            matches!(&got[0], DbResponse { ticket: 1, reply: DbReply::Schema(Ok(o)) }
                if o.len() == 1 && o[0].count == Some(2)
                    && o[0].edit == crate::Editable::Rowid { alias: "rowid" }),
            "{got:?}"
        );
        assert!(
            matches!(&got[1], DbResponse { ticket: 2, reply: DbReply::Structure(Ok(s)) } if s.columns.len() == 1)
        );
        assert!(matches!(
            &got[2],
            DbResponse {
                ticket: 3,
                reply: DbReply::Info(Ok(_))
            }
        ));
        assert!(matches!(&got[3], DbResponse { ticket: 4, reply: DbReply::Check(Ok(c)) } if c.ok));
        assert_eq!(
            got[4],
            DbResponse {
                ticket: 5,
                reply: DbReply::Done(Ok(()))
            }
        );
        assert!(matches!(
            &got[5],
            DbResponse {
                ticket: 6,
                reply: DbReply::Executed(Ok(crate::SqlOutcome::Changed(c)))
            } if c.rows == 2
        ));
        drop(worker);
        let db = Database::open(&work).unwrap();
        assert_eq!(
            db.query("SELECT sum(a) FROM t").unwrap().rows,
            vec![vec![crate::Cell::Int(23)]]
        );
    }

    #[test]
    fn edit_worker_answers_rows_cells_edits_and_snapshots() {
        use crate::{ChangeValue, EditValue, INLINE_VALUE_MAX, SqlValue};
        let dir = tempfile::tempdir().unwrap();
        let work = sample(dir.path());
        let values = dir.path().join("values");
        std::fs::create_dir(&values).unwrap();
        let paths = EditPaths {
            work: work.clone(),
            baseline: dir.path().join("base.db"),
            values: values.clone(),
        };
        let worker = DbWorker::spawn_edit(paths, |_| Ok(u64::MAX));
        worker.send(DbRequest::Rows {
            ticket: 1,
            query: RowsQuery {
                table: "t".into(),
                order: Some(("a".into(), true)),
                filters: Vec::new(),
                offset: 0,
                limit: 10,
            },
        });
        let big = vec![7u8; INLINE_VALUE_MAX + 1];
        worker.send(DbRequest::Apply {
            ticket: 2,
            edit: GridEdit::Set {
                table: "t".into(),
                key: RowKey::Rowid(1),
                column: "a".into(),
                value: EditValue::Value(SqlValue::Blob(big.clone())),
            },
        });
        worker.send(DbRequest::Cell {
            ticket: 3,
            table: "t".into(),
            key: RowKey::Rowid(1),
            column: "a".into(),
        });
        let out = dir.path().join("cell.bin");
        worker.send(DbRequest::CellToFile {
            ticket: 4,
            table: "t".into(),
            key: RowKey::Rowid(1),
            column: "a".into(),
            dest: out.clone(),
        });
        worker.send(DbRequest::Execute {
            ticket: 5,
            sql: "DELETE FROM t WHERE a = 2".into(),
        });
        let export = dir.path().join("export-1.db");
        worker.send(DbRequest::Snapshot {
            ticket: 6,
            dest: export.clone(),
        });
        let got = wait_for(&worker, 6, Duration::from_secs(10));
        assert_eq!(got.len(), 6, "{got:?}");
        assert!(
            matches!(&got[0], DbResponse { ticket: 1, reply: DbReply::RowsPage(Ok(p)) }
                if p.keys == vec![Some(RowKey::Rowid(2)), Some(RowKey::Rowid(1))]),
            "{got:?}"
        );
        let DbResponse {
            ticket: 2,
            reply: DbReply::Changed(Ok(change)),
        } = &got[1]
        else {
            panic!("{got:?}");
        };
        let ChangeValue::Stored { name, .. } = &change.params[0] else {
            panic!("{change:?}");
        };
        assert_eq!(std::fs::read(values.join(name)).unwrap(), big);
        assert!(
            matches!(&got[2], DbResponse { ticket: 3, reply: DbReply::Cell(Ok(crate::FullValue::Blob(b))) } if *b == big)
        );
        assert_eq!(
            got[3],
            DbResponse {
                ticket: 4,
                reply: DbReply::Written(Ok(big.len() as u64))
            }
        );
        assert!(
            matches!(&got[4], DbResponse { ticket: 5, reply: DbReply::Executed(Ok(crate::SqlOutcome::Changed(c))) } if c.rows == 1)
        );
        assert!(matches!(
            &got[5],
            DbResponse {
                ticket: 6,
                reply: DbReply::Written(Ok(n))
            } if *n > 0
        ));
        assert!(export.exists());
    }

    #[test]
    fn a_read_worker_refuses_edits_and_debug_shows_no_text() {
        let dir = tempfile::tempdir().unwrap();
        let worker = DbWorker::spawn(sample(dir.path()));
        let secret = "hunter2-secret";
        let apply = DbRequest::Apply {
            ticket: 1,
            edit: GridEdit::Delete {
                table: "t".into(),
                keys: vec![RowKey::Rowid(1)],
            },
        };
        let execute = DbRequest::Execute {
            ticket: 2,
            sql: format!("SELECT '{secret}'"),
        };
        let shown = format!(
            "{execute:?} {:?} {:?}",
            DbRequest::Query {
                ticket: 3,
                sql: secret.into()
            },
            DbRequest::Snapshot {
                ticket: 4,
                dest: PathBuf::from(secret)
            }
        );
        assert!(!shown.contains(secret), "{shown}");
        assert_eq!(
            DbRequest::Snapshot {
                ticket: 4,
                dest: PathBuf::new()
            }
            .answer_deadline(),
            Duration::from_secs(242)
        );
        worker.send(apply);
        worker.send(execute);
        let got = wait_for(&worker, 2, Duration::from_secs(5));
        assert_eq!(
            got[0],
            DbResponse {
                ticket: 1,
                reply: DbReply::Changed(Err(SqlError::Denied(crate::BROWSE_ONLY.into())))
            }
        );
        assert!(matches!(
            &got[1],
            DbResponse {
                ticket: 2,
                reply: DbReply::Executed(Ok(crate::SqlOutcome::Rows(_)))
            }
        ));
    }

    #[test]
    fn a_long_request_waits_for_its_own_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let abandoned = counter(0);
        let mut options = WorkerOptions::new(
            Duration::from_millis(300),
            Duration::from_millis(200),
            abandoned,
        );
        options.handler = |db, values, req| {
            std::thread::sleep(Duration::from_millis(600));
            handle(db, values, req)
        };
        let worker = DbWorker::spawn_with_options(sample(dir.path()), options);
        worker.send(DbRequest::QuickCheck { ticket: 1 });
        let got = wait_for(&worker, 1, Duration::from_secs(3));
        assert!(
            matches!(&got[..], [DbResponse { ticket: 1, reply: DbReply::Check(Ok(c)) }] if c.ok),
            "{got:?}"
        );
        assert_eq!(abandoned.load(Ordering::SeqCst), 0);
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

    fn no_secret(_: &str) -> bool {
        false
    }

    fn search_for(text: &str) -> SearchSpec {
        SearchSpec {
            text: text.into(),
            case: false,
            regex: false,
        }
    }

    #[test]
    fn search_deadline_follows_its_total_limit() {
        let req = DbRequest::Search {
            ticket: 1,
            spec: search_for("x"),
            secret: no_secret,
        };
        assert_eq!(
            req.answer_deadline(),
            SEARCH_TOTAL_LIMIT + 2 * QUERY_TIMEOUT + Duration::from_secs(2)
        );
        let shown = format!(
            "{req:?} {:?}",
            DbRequest::Locate {
                ticket: 2,
                table: "secret".into(),
                key: RowKey::Rowid(99),
            }
        );
        assert!(
            !shown.contains("secret") && !shown.contains("99"),
            "{shown}"
        );
    }

    #[test]
    fn a_stopped_search_answers_with_what_it_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE t(a TEXT);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 200000)
             INSERT INTO t SELECT printf('%.200c', 'y') || x FROM c;",
        )
        .unwrap();
        drop(conn);
        let worker = DbWorker::spawn(path);
        // Opened and idle first, so the busy mark below is the search's.
        worker.send(DbRequest::Tables { ticket: 1 });
        assert_eq!(wait_for(&worker, 1, Duration::from_secs(5)).len(), 1);
        let mut spec = search_for("y{150}z");
        spec.regex = true;
        worker.send(DbRequest::Search {
            ticket: 2,
            spec,
            secret: no_secret,
        });
        let start = Instant::now();
        while lock(&worker.shared.running).is_none() && start.elapsed() < Duration::from_secs(5) {
            std::hint::spin_loop();
        }
        worker.cancel();
        let got = wait_for(&worker, 1, Duration::from_secs(10));
        assert!(
            matches!(
                &got[..],
                [DbResponse { ticket: 2, reply: DbReply::Search(Ok(o)) }] if o.stopped && !o.timed_out
            ),
            "{got:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
        assert!(worker.poll().is_empty());
        // The next search isn't stopped by the last cancel.
        worker.send(DbRequest::Search {
            ticket: 3,
            spec: search_for("y1999"),
            secret: no_secret,
        });
        let got = wait_for(&worker, 1, Duration::from_secs(10));
        assert!(
            matches!(
                &got[..],
                [DbResponse { ticket: 3, reply: DbReply::Search(Ok(o)) }] if !o.stopped && o.hits.len() == 111
            ),
            "{got:?}"
        );
    }

    #[test]
    fn a_slow_table_is_skipped_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE a(t TEXT); INSERT INTO a VALUES ('needle in a');
             CREATE TABLE big(t TEXT);
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000000)
             INSERT INTO big SELECT 'y' || x FROM c;
             CREATE TABLE c(t TEXT); INSERT INTO c VALUES ('needle in c');",
        )
        .unwrap();
        drop(conn);
        let worker = DbWorker::spawn_with_options(
            path,
            WorkerOptions::new(
                Duration::from_millis(50),
                Duration::from_secs(5),
                counter(0),
            ),
        );
        // A call of the regexp function per row: far over 50 ms for `big`.
        let mut spec = search_for("needle");
        spec.regex = true;
        worker.send(DbRequest::Search {
            ticket: 4,
            spec,
            secret: no_secret,
        });
        let got = wait_for(&worker, 1, Duration::from_secs(10));
        let [
            DbResponse {
                ticket: 4,
                reply: DbReply::Search(Ok(o)),
            },
        ] = &got[..]
        else {
            panic!("{got:?}");
        };
        assert!(!o.stopped && !o.timed_out, "{o:?}");
        assert_eq!(
            o.skipped,
            vec![("big".to_string(), "took too long".to_string())]
        );
        let tables: Vec<&str> = o.hits.iter().map(|h| h.table.as_str()).collect();
        assert_eq!(tables, vec!["a", "c"]);
        assert_eq!(o.tables_searched, 2);
    }

    /// Every table holds two cells far over the scan cap that a counted
    /// class searches slowly: each table outruns the 50 ms limit, and the
    /// whole search its 400 ms total. It still ends with `Ok`, soon after.
    #[test]
    fn search_past_deadline_ends_with_a_final_answer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        let mut state: u64 = 7;
        let cell: String = (0..(1usize << 20))
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                if state >> 63 == 1 { 'x' } else { 'y' }
            })
            .collect();
        for t in 0..8 {
            conn.execute_batch(&format!("CREATE TABLE t{t}(a TEXT, b TEXT)"))
                .unwrap();
            conn.execute(&format!("INSERT INTO t{t} VALUES (?1, ?1)"), [&cell])
                .unwrap();
        }
        drop(conn);
        let mut options = WorkerOptions::new(
            Duration::from_millis(50),
            Duration::from_secs(1),
            counter(0),
        );
        options.search_total = Duration::from_millis(400);
        let worker = DbWorker::spawn_with_options(path, options);
        worker.send(DbRequest::Tables { ticket: 1 });
        assert_eq!(wait_for(&worker, 1, Duration::from_secs(5)).len(), 1);
        let mut spec = search_for("[xy]{400}[^xy]");
        spec.regex = true;
        spec.case = true;
        let start = Instant::now();
        worker.send(DbRequest::Search {
            ticket: 5,
            spec,
            secret: no_secret,
        });
        let got = wait_for(&worker, 1, Duration::from_secs(10));
        let took = start.elapsed();
        let [
            DbResponse {
                ticket: 5,
                reply: DbReply::Search(Ok(o)),
            },
        ] = &got[..]
        else {
            panic!("{got:?}");
        };
        assert!(o.timed_out || o.stopped, "{o:?}");
        assert!(took < Duration::from_secs(2), "{took:?}");
        assert!(
            o.skipped.iter().all(|(_, why)| why == "took too long"),
            "{:?}",
            o.skipped
        );
    }

    #[test]
    fn early_cancel_stops_only_its_search() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('hit');")
            .unwrap();
        drop(conn);
        let worker = DbWorker::spawn(path);
        worker.send(DbRequest::Tables { ticket: 1 });
        assert_eq!(wait_for(&worker, 1, Duration::from_secs(5)).len(), 1);
        // A query that runs a while, then the search queued behind it.
        worker.send(DbRequest::Query {
            ticket: 2,
            sql: "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c \
                  WHERE x < 3000000) SELECT count(*) FROM c"
                .into(),
        });
        worker.send(DbRequest::Search {
            ticket: 3,
            spec: search_for("hit"),
            secret: no_secret,
        });
        worker.cancel_search(3);
        // Unknown and finished tickets do nothing.
        worker.cancel_search(1);
        worker.cancel_search(99);
        let got = wait_for(&worker, 2, Duration::from_secs(10));
        assert!(
            matches!(&got[0], DbResponse { ticket: 2, reply: DbReply::Rows(Ok(r)) }
                if r.rows == vec![vec![crate::Cell::Int(3_000_000)]]),
            "{got:?}"
        );
        assert!(
            matches!(&got[1], DbResponse { ticket: 3, reply: DbReply::Search(Ok(o)) }
                if o.stopped && o.hits.is_empty()),
            "{got:?}"
        );
        // The next search runs in full.
        worker.send(DbRequest::Search {
            ticket: 4,
            spec: search_for("hit"),
            secret: no_secret,
        });
        let got = wait_for(&worker, 1, Duration::from_secs(5));
        assert!(
            matches!(&got[..], [DbResponse { ticket: 4, reply: DbReply::Search(Ok(o)) }]
                if !o.stopped && o.hits.len() == 1),
            "{got:?}"
        );
    }
}
