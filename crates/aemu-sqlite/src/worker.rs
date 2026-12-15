//! A database on its own thread, so the UI never waits for SQLite.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use rusqlite::InterruptHandle;

use crate::{Database, QueryResult, SqlError, TableInfo};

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
}

/// What the worker thread and its handle share.
struct Shared {
    /// The open database's interrupt handle, while there is one.
    interrupt: Mutex<Option<InterruptHandle>>,
    /// The handle was dropped: the thread stops before the next request.
    closed: AtomicBool,
    /// The thread has ended (and closed the database).
    finished: Arc<AtomicBool>,
}

impl Shared {
    fn interrupt(&self) {
        let guard = self.interrupt.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(handle) = guard.as_ref() {
            handle.interrupt();
        }
    }
}

/// Sets `finished` when the thread ends, however it ends.
struct Finished(Arc<AtomicBool>);

impl Drop for Finished {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A [`Database`] on its own thread. Requests run in order; [`DbWorker::poll`]
/// collects the answers without waiting. Dropping the handle stops the
/// running statement and ends the thread.
pub struct DbWorker {
    requests: mpsc::Sender<DbRequest>,
    responses: mpsc::Receiver<DbResponse>,
    /// Answers requests itself when the thread is gone (or never started).
    fallback: mpsc::Sender<DbResponse>,
    shared: Arc<Shared>,
}

impl DbWorker {
    /// Starts a thread that opens `path` (see [`Database::open`]); if that
    /// fails, every request is answered with the open error.
    pub fn spawn(path: PathBuf) -> DbWorker {
        Self::spawn_with(move || Database::open(&path))
    }

    fn spawn_with(open: impl FnOnce() -> Result<Database, SqlError> + Send + 'static) -> DbWorker {
        let (requests, request_rx) = mpsc::channel::<DbRequest>();
        let (fallback, responses) = mpsc::channel::<DbResponse>();
        let shared = Arc::new(Shared {
            interrupt: Mutex::new(None),
            closed: AtomicBool::new(false),
            finished: Arc::new(AtomicBool::new(false)),
        });
        let thread_shared = Arc::clone(&shared);
        let out = fallback.clone();
        let started = std::thread::Builder::new()
            .name("aemu-sqlite".into())
            .spawn(move || serve(open, request_rx, out, thread_shared));
        if started.is_err() {
            shared.finished.store(true, Ordering::SeqCst);
        }
        DbWorker {
            requests,
            responses,
            fallback,
            shared,
        }
    }

    /// Queues a request; its answer carries the same ticket.
    pub fn send(&self, req: DbRequest) {
        if let Err(mpsc::SendError(req)) = self.requests.send(req) {
            let err = SqlError::Other("The database worker has stopped.".into());
            let _ = self.fallback.send(answer_with_error(&req, err));
        }
    }

    /// Answers that have arrived since the last poll, in request order.
    pub fn poll(&self) -> Vec<DbResponse> {
        self.responses.try_iter().collect()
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
        self.shared.closed.store(true, Ordering::SeqCst);
        self.shared.interrupt();
        // Dropping `requests` then wakes the thread, which ends.
    }
}

fn serve(
    open: impl FnOnce() -> Result<Database, SqlError>,
    requests: mpsc::Receiver<DbRequest>,
    out: mpsc::Sender<DbResponse>,
    shared: Arc<Shared>,
) {
    let _finished = Finished(Arc::clone(&shared.finished));
    let db = open();
    if let Ok(db) = &db {
        *shared.interrupt.lock().unwrap_or_else(|e| e.into_inner()) = Some(db.interrupt_handle());
        // Dropped before the first statement: a drop that raced the open
        // would otherwise find no handle to interrupt.
        if shared.closed.load(Ordering::SeqCst) {
            return;
        }
    }
    while let Ok(req) = requests.recv() {
        if shared.closed.load(Ordering::SeqCst) {
            break;
        }
        let response = match &db {
            Ok(db) => handle(db, req),
            Err(e) => answer_with_error(&req, e.clone()),
        };
        if out.send(response).is_err() {
            break;
        }
    }
    // Forget the handle before the database closes.
    *shared.interrupt.lock().unwrap_or_else(|e| e.into_inner()) = None;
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

fn answer_with_error(req: &DbRequest, err: SqlError) -> DbResponse {
    let reply = match req {
        DbRequest::Tables { .. } => DbReply::Tables(Err(err)),
        DbRequest::Page { .. } | DbRequest::Query { .. } => DbReply::Rows(Err(err)),
        DbRequest::Count { .. } => DbReply::Count(Err(err)),
    };
    DbResponse {
        ticket: req.ticket(),
        reply,
    }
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
}
