//! A device stream read by blocking code.
//!
//! [`blocking_reader`] pumps an [`ExecOutStream`] from an async task into a
//! bounded channel (16 chunks of at most 64 KiB), and [`ChannelReader`] reads
//! the chunks as a `std::io::Read`, so a scanner can run on a blocking
//! worker. The pump owns the stream: when it stops (the reader was dropped,
//! [`PumpStop::stop`] was called, or the stream ended) the stream is
//! dropped, which kills adb.

use aemu_adb::{AdbError, ExecOutStream};
use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use tokio::io::AsyncReadExt;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Bytes read from adb at a time.
const CHUNK: usize = 64 * 1024;
/// Chunks waiting in the channel at most.
const DEPTH: usize = 16;

enum Msg {
    Data(Vec<u8>),
    /// The stream ended; adb's exit code (`None`: unknown, or it failed
    /// without one).
    End(Option<i32>),
}

/// What the reader and the pump share.
#[derive(Default)]
struct Shared {
    stopped: AtomicBool,
    /// Woken on a stop.
    stop: Notify,
    /// Woken when the reader took a chunk (room in the channel).
    room: Notify,
}

impl Shared {
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.stop.notify_waiters();
    }

    async fn stopped(&self) {
        loop {
            let waiting = self.stop.notified();
            if self.stopped.load(Ordering::SeqCst) {
                return;
            }
            waiting.await;
        }
    }
}

/// Stops the pump of a [`ChannelReader`] from async code (a cancel), which
/// drops the stream and so kills adb; the reader then sees the end.
#[derive(Clone)]
pub(crate) struct PumpStop(Arc<Shared>);

impl PumpStop {
    pub(crate) fn stop(&self) {
        self.0.stop();
    }
}

/// The blocking side of a pumped stream. Dropping it stops the pump.
pub(crate) struct ChannelReader {
    rx: Receiver<Msg>,
    chunk: Vec<u8>,
    at: usize,
    shared: Arc<Shared>,
    /// Set once the end came: adb's exit code (`Some(None)`: unknown).
    exit: Option<Option<i32>>,
}

impl std::fmt::Debug for ChannelReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let left = self.chunk.len().saturating_sub(self.at);
        write!(f, "ChannelReader(buffered: {left} bytes)")
    }
}

impl ChannelReader {
    /// A handle that stops the pump.
    pub(crate) fn stopper(&self) -> PumpStop {
        PumpStop(self.shared.clone())
    }

    /// adb's exit code, once the stream has ended by itself (not when it was
    /// stopped, or adb's end couldn't be told).
    pub(crate) fn exit_code(&self) -> Option<i32> {
        self.exit.flatten()
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(rest) = self.chunk.get(self.at..)
                && !rest.is_empty()
            {
                let n = rest.len().min(buf.len());
                if let (Some(to), Some(from)) = (buf.get_mut(..n), rest.get(..n)) {
                    to.copy_from_slice(from);
                }
                self.at += n;
                return Ok(n);
            }
            if self.exit.is_some() || self.shared.stopped.load(Ordering::SeqCst) {
                return Ok(0);
            }
            let msg = match self.rx.try_recv() {
                Ok(m) => Some(m),
                Err(TryRecvError::Empty) => self.rx.recv().ok(),
                Err(TryRecvError::Disconnected) => None,
            };
            self.shared.room.notify_one();
            match msg {
                Some(Msg::Data(d)) => {
                    self.chunk = d;
                    self.at = 0;
                }
                Some(Msg::End(code)) => self.exit = Some(code),
                // The pump stopped without an end: a stop.
                None => return Ok(0),
            }
        }
    }
}

impl Drop for ChannelReader {
    fn drop(&mut self) {
        self.shared.stop();
    }
}

/// Sends `msg`, waiting for room; false when the pump should stop.
async fn send(tx: &SyncSender<Msg>, shared: &Shared, mut msg: Msg) -> bool {
    loop {
        match tx.try_send(msg) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(m)) => {
                msg = m;
                tokio::select! {
                    () = shared.stopped() => return false,
                    () = shared.room.notified() => {}
                }
            }
        }
    }
}

/// Pumps `stream` into a [`ChannelReader`] from a tokio task (see the module
/// notes). The task ends when the stream ends (after adb's exit was read),
/// when the reader is dropped, or on a [`ChannelReader::stopper`] stop.
pub(crate) fn blocking_reader(stream: ExecOutStream) -> (ChannelReader, JoinHandle<()>) {
    let (tx, rx) = sync_channel(DEPTH);
    let shared = Arc::new(Shared::default());
    let pump_shared = shared.clone();
    let pump = tokio::spawn(async move {
        let shared = pump_shared;
        let mut stream = stream;
        loop {
            let mut chunk = vec![0u8; CHUNK];
            let read = tokio::select! {
                () = shared.stopped() => return,
                r = stream.read(&mut chunk) => r,
            };
            match read {
                Ok(0) => {
                    let code = tokio::select! {
                        () = shared.stopped() => return,
                        r = stream.finish() => match r {
                            Ok(()) => Some(0),
                            Err(AdbError::Failed { code, .. }) => code,
                            Err(_) => None,
                        },
                    };
                    send(&tx, &shared, Msg::End(code)).await;
                    return;
                }
                Ok(n) => {
                    chunk.truncate(n);
                    if !send(&tx, &shared, Msg::Data(chunk)).await {
                        return;
                    }
                }
                Err(_) => {
                    send(&tx, &shared, Msg::End(None)).await;
                    return;
                }
            }
        }
    });
    let reader = ChannelReader {
        rx,
        chunk: Vec::new(),
        at: 0,
        shared,
        exit: None,
    };
    (reader, pump)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use aemu_adb::Adb;
    use aemu_testkit::scripts::fake_adb;
    use std::io::Read;
    use std::time::{Duration, Instant};

    const S: &str = "emulator-5554";

    fn pid_alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bytes_come_through_whole_and_in_order() {
        let tmp = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
        let file = tmp.path().join("data.bin");
        std::fs::write(&file, &data).unwrap();
        let (bin, _) = fake_adb(tmp.path(), &format!("cat '{}'", file.display()));
        let adb = Adb::new(bin, 5137, vec![]);
        let stream = adb.exec_out_stream(S, &["cat", "/sdcard/a"]).await.unwrap();
        let (mut reader, pump) = blocking_reader(stream);
        let got = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            (out, reader.exit_code())
        })
        .await
        .unwrap();
        assert_eq!(got.0.len(), data.len());
        assert!(got.0 == data, "the bytes changed on the way");
        assert_eq!(got.1, Some(0), "adb ended with 0");
        tokio::time::timeout(Duration::from_secs(5), pump)
            .await
            .expect("the pump ended")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reader_drop_stops_pump() {
        let tmp = tempfile::tempdir().unwrap();
        let pidfile = tmp.path().join("pid");
        // Endless output: the channel fills up and the pump waits.
        let body = format!("echo $$ > '{}'\nexec yes", pidfile.display());
        let (bin, _) = fake_adb(tmp.path(), &body);
        let adb = Adb::new(bin, 5137, vec![]);
        let stream = adb.exec_out_stream(S, &["cat", "/sdcard/a"]).await.unwrap();
        let (mut reader, pump) = blocking_reader(stream);
        let reader = tokio::task::spawn_blocking(move || {
            let mut first = [0u8; 4];
            reader.read_exact(&mut first).unwrap();
            assert_eq!(&first, b"y\ny\n");
            reader
        })
        .await
        .unwrap();
        let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_owned();
        assert!(pid_alive(&pid));
        // Let the channel fill, so the pump is waiting for room.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!pump.is_finished());
        drop(reader);
        tokio::time::timeout(Duration::from_secs(5), pump)
            .await
            .expect("the pump stopped when the reader went")
            .unwrap();
        let started = Instant::now();
        while pid_alive(&pid) {
            assert!(started.elapsed() < Duration::from_secs(5), "adb survived");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_ends_a_quiet_stream_and_the_reader_sees_its_end() {
        let tmp = tempfile::tempdir().unwrap();
        let pidfile = tmp.path().join("pid");
        let body = format!("echo $$ > '{}'\nexec sleep 600", pidfile.display());
        let (bin, _) = fake_adb(tmp.path(), &body);
        let adb = Adb::new(bin, 5137, vec![]);
        let stream = adb.exec_out_stream(S, &["cat", "/sdcard/a"]).await.unwrap();
        let (mut reader, pump) = blocking_reader(stream);
        let stop = reader.stopper();
        let read = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let _ = reader.read_to_end(&mut out);
            out.len()
        });
        let started = Instant::now();
        while !pidfile.exists() {
            assert!(started.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_owned();
        stop.stop();
        let n = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("the blocked read returned")
            .unwrap();
        assert_eq!(n, 0);
        tokio::time::timeout(Duration::from_secs(5), pump)
            .await
            .expect("the pump stopped")
            .unwrap();
        while pid_alive(&pid) {
            assert!(started.elapsed() < Duration::from_secs(10), "adb survived");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_run_reports_its_exit_code() {
        let tmp = tempfile::tempdir().unwrap();
        let (bin, _) = fake_adb(tmp.path(), "printf abc; exit 97");
        let adb = Adb::new(bin, 5137, vec![]);
        let stream = adb.exec_out_stream(S, &["cat", "/sdcard/a"]).await.unwrap();
        let (mut reader, _pump) = blocking_reader(stream);
        let (out, code) = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            (out, reader.exit_code())
        })
        .await
        .unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(code, Some(97));
    }
}
