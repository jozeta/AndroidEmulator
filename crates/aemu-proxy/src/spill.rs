//! Spill files: bodies too large for memory go to owner-only files in the
//! store's private folder, written by one blocking writer thread per store.
//!
//! The proxy's async path never does file I/O: it hands chunks to the writer
//! over a channel whose backlog is bounded (bytes and messages). When the
//! backlog is full the chunk is refused and the caller cuts the body there,
//! so a slow disk costs stored bytes, never a stalled connection. Control
//! messages bypass the backlog so a Remove is never lost; their count is
//! bounded by the flows that exist.
//!
//! Spilling stops while less than the free-space floor (1 GiB, shared with
//! device transfers) is free on the volume: the floor protects the disk as a
//! whole, while each store's own `max_spill_total` (4 GiB) bounds what one
//! store may hold.
//!
//! File names are `<flow id>-req`, `<flow id>-res` and the same with
//! `-decoded`; nothing in a name comes from traffic. The folder and its files
//! are removed when the store is dropped.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};

use crate::flow::Side;

/// Backlog the writer may have: bytes not yet on disk.
pub(crate) const QUEUE_BYTES: usize = 32 * 1024 * 1024;
/// Backlog the writer may have: data messages not yet written.
pub(crate) const QUEUE_MSGS: usize = 4096;
/// The writer looks at the free space again after this many bytes.
pub(crate) const CHECK_EVERY: u64 = 16 * 1024 * 1024;
/// While the disk is low, a spill attempt looks again at most this often.
pub(crate) const RECHECK: std::time::Duration = std::time::Duration::from_secs(1);

/// One spill file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct SpillKey {
    pub id: u64,
    pub side: Side,
    pub decoded: bool,
}

impl SpillKey {
    pub fn raw(id: u64, side: Side) -> SpillKey {
        SpillKey {
            id,
            side,
            decoded: false,
        }
    }

    pub fn decoded(id: u64, side: Side) -> SpillKey {
        SpillKey {
            id,
            side,
            decoded: true,
        }
    }

    pub fn file_name(self) -> String {
        let side = match self.side {
            Side::Request => "req",
            Side::Response => "res",
        };
        let suffix = if self.decoded { "-decoded" } else { "" };
        format!("{}-{side}{suffix}", self.id)
    }
}

/// The flow id a spill file name starts with, if it is one of ours.
fn id_of_file_name(name: &str) -> Option<u64> {
    let (id, rest) = name.split_once('-')?;
    matches!(rest, "req" | "res" | "req-decoded" | "res-decoded")
        .then(|| id.parse().ok())
        .flatten()
}

/// Reads the free space of the volume holding a path.
pub(crate) type FreeSpaceFn = fn(&Path) -> io::Result<u64>;

/// The writer's backlog caps, the free-space rule (and, in tests, a slow
/// disk).
#[derive(Debug, Clone)]
pub(crate) struct SpillConfig {
    pub queue_bytes: usize,
    pub queue_msgs: usize,
    pub free: FreeSpaceFn,
    pub min_free: u64,
    pub recheck: std::time::Duration,
    #[cfg(test)]
    pub delay: std::time::Duration,
}

impl Default for SpillConfig {
    fn default() -> Self {
        SpillConfig {
            queue_bytes: QUEUE_BYTES,
            queue_msgs: QUEUE_MSGS,
            free: aemu_platform::free_space,
            min_free: aemu_platform::MIN_FREE_DISK,
            recheck: RECHECK,
            #[cfg(test)]
            delay: std::time::Duration::ZERO,
        }
    }
}

enum Msg {
    Open(SpillKey),
    Data(SpillKey, Vec<u8>),
    Close(SpillKey),
    Remove(SpillKey),
    /// Remove every file of a flow below this id (the store was cleared).
    RemoveBelow(u64),
    Barrier(mpsc::SyncSender<()>),
    /// Stop now: close every file, remove the folder, then answer.
    Shutdown(mpsc::SyncSender<()>),
}

#[derive(Default)]
struct Backlog {
    bytes: usize,
    msgs: usize,
}

struct Shared {
    cfg: SpillConfig,
    backlog: Mutex<Backlog>,
    /// Files the writer could not create or write in full: bytes on disk.
    short: Mutex<HashMap<SpillKey, u64>>,
    /// Less than `min_free` is free (or the free space can't be read): new
    /// spills are refused until a removal frees enough again.
    disk_low: AtomicBool,
    /// When the free space was last looked at.
    last_check: Mutex<Option<std::time::Instant>>,
}

impl Shared {
    fn release(&self, bytes: usize) {
        let mut b = self.backlog.lock().unwrap_or_else(PoisonError::into_inner);
        b.bytes = b.bytes.saturating_sub(bytes);
        b.msgs = b.msgs.saturating_sub(1);
    }

    fn mark_short(&self, key: SpillKey, written: u64) {
        self.short
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, written);
    }

    /// Looks at the free space and records whether it is below the floor.
    fn check_disk(&self, dir: &Path) -> bool {
        let low = (self.cfg.free)(dir).map_or(true, |free| free < self.cfg.min_free);
        self.disk_low.store(low, Ordering::Relaxed);
        *self
            .last_check
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(std::time::Instant::now());
        low
    }
}

/// The store's spill folder and its writer thread. Without a usable folder
/// (it could not be made private) nothing is spilled: bodies are cut at what
/// fits in memory.
pub(crate) struct Spill {
    dir: PathBuf,
    tx: Option<Sender<Msg>>,
    shared: Arc<Shared>,
}

impl Spill {
    pub fn start(dir: PathBuf, cfg: SpillConfig) -> Spill {
        let shared = Arc::new(Shared {
            cfg,
            backlog: Mutex::new(Backlog::default()),
            short: Mutex::new(HashMap::new()),
            disk_low: AtomicBool::new(false),
            last_check: Mutex::new(None),
        });
        let tx = match aemu_platform::ensure_private_dir(&dir) {
            Ok(()) => {
                if shared.check_disk(&dir) {
                    tracing::warn!("little disk space free; large flow bodies are cut");
                }
                let (tx, rx) = mpsc::channel();
                let thread_dir = dir.clone();
                let thread_shared = Arc::clone(&shared);
                let spawned = std::thread::Builder::new()
                    .name("aemu-flow-spill".into())
                    .spawn(move || writer(&thread_dir, &thread_shared, rx));
                match spawned {
                    Ok(_) => Some(tx),
                    Err(e) => {
                        tracing::warn!(error = %e, "flow spill writer did not start; large bodies are cut");
                        None
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "flow spill folder unusable; large bodies are cut");
                None
            }
        };
        Spill { dir, tx, shared }
    }

    pub fn usable(&self) -> bool {
        self.tx.is_some()
    }

    /// Less than the free-space floor is free: nothing new is spilled.
    /// While it is, a spill attempt looks again at most once per `recheck`,
    /// so spilling resumes once space is freed.
    fn disk_low(&self) -> bool {
        if !self.shared.disk_low.load(Ordering::Relaxed) {
            return false;
        }
        let due = self
            .shared
            .last_check
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none_or(|at| at.elapsed() >= self.shared.cfg.recheck);
        if due {
            self.shared.check_disk(&self.dir)
        } else {
            true
        }
    }

    /// Whether the disk is below the floor, looked at again at most once
    /// per `recheck` (for a writer that isn't the spill thread: a session
    /// being loaded).
    pub fn disk_low_throttled(&self) -> bool {
        let due = self
            .shared
            .last_check
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none_or(|at| at.elapsed() >= self.shared.cfg.recheck);
        if due {
            self.shared.check_disk(&self.dir)
        } else {
            self.shared.disk_low.load(Ordering::Relaxed)
        }
    }

    /// Looks at the free space now; true when it is below the floor.
    pub fn check_disk_now(&self) -> bool {
        self.shared.check_disk(&self.dir)
    }

    pub fn path(&self, key: SpillKey) -> PathBuf {
        self.dir.join(key.file_name())
    }

    fn send(&self, msg: Msg) -> bool {
        self.tx.as_ref().is_some_and(|tx| tx.send(msg).is_ok())
    }

    /// Queues `bytes` for `key` (opening the file first when `open`), or
    /// gives them back when the backlog is full, the disk is low or there
    /// is no writer. Never blocks.
    pub fn write(&self, key: SpillKey, bytes: Vec<u8>, open: bool) -> Result<(), Vec<u8>> {
        let Some(tx) = &self.tx else {
            return Err(bytes);
        };
        if self.disk_low() {
            return Err(bytes);
        }
        {
            let mut b = self
                .shared
                .backlog
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let cfg = &self.shared.cfg;
            if b.msgs >= cfg.queue_msgs || b.bytes.saturating_add(bytes.len()) > cfg.queue_bytes {
                return Err(bytes);
            }
            b.msgs += 1;
            b.bytes += bytes.len();
        }
        if open {
            let _ = tx.send(Msg::Open(key));
        }
        match tx.send(Msg::Data(key, bytes)) {
            Ok(()) => Ok(()),
            // The writer is gone (it only stops with the store).
            Err(mpsc::SendError(msg)) => {
                let bytes = match msg {
                    Msg::Data(_, bytes) => bytes,
                    _ => Vec::new(),
                };
                self.shared.release(bytes.len());
                Err(bytes)
            }
        }
    }

    pub fn close(&self, key: SpillKey) {
        self.send(Msg::Close(key));
    }

    pub fn remove(&self, key: SpillKey) {
        self.send(Msg::Remove(key));
    }

    pub fn remove_below(&self, id: u64) {
        self.send(Msg::RemoveBelow(id));
    }

    /// Bytes on disk when the writer failed for this file.
    pub fn short(&self, key: SpillKey) -> Option<u64> {
        self.shared
            .short
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied()
    }

    /// Blocks until everything queued so far has been handled.
    pub fn sync(&self) {
        let (tx, rx) = mpsc::sync_channel(1);
        if self.send(Msg::Barrier(tx)) {
            let _ = rx.recv();
        }
    }

    /// Ends the writer after what is queued so far and removes the folder,
    /// waiting at most `wait`; whether it is done. Later spills are refused
    /// (their bodies are cut at what fits in memory).
    pub fn shutdown(&self, wait: std::time::Duration) -> bool {
        let (tx, rx) = mpsc::sync_channel(1);
        if !self.send(Msg::Shutdown(tx)) {
            // No writer, or it has ended already.
            return true;
        }
        !matches!(rx.recv_timeout(wait), Err(mpsc::RecvTimeoutError::Timeout))
    }

    /// Reads up to `len` bytes at `offset` of a spill file.
    pub fn read(&self, key: SpillKey, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut file = File::open(self.path(key))?;
        file.seek(SeekFrom::Start(offset))?;
        let mut out = Vec::with_capacity(len.min(1024 * 1024));
        file.take(len as u64).read_to_end(&mut out)?;
        Ok(out)
    }
}

/// The one blocking writer. Ends when the store drops its sender or asks
/// it to shut down, then removes the folder.
fn writer(dir: &Path, shared: &Shared, rx: Receiver<Msg>) {
    let mut files: HashMap<SpillKey, (File, u64)> = HashMap::new();
    let mut since_check = 0u64;
    let mut done = None;
    for msg in rx.iter() {
        match msg {
            Msg::Open(key) => {
                #[cfg(test)]
                std::thread::sleep(shared.cfg.delay);
                if shared.check_disk(dir) {
                    shared.mark_short(key, 0);
                    continue;
                }
                since_check = 0;
                match aemu_platform::create_private_file(&dir.join(key.file_name())) {
                    Ok(file) => {
                        files.insert(key, (file, 0));
                    }
                    Err(e) => {
                        tracing::warn!(file = %key.file_name(), error = %e, "could not create a flow spill file");
                        shared.mark_short(key, 0);
                    }
                }
            }
            Msg::Data(key, bytes) => {
                #[cfg(test)]
                std::thread::sleep(shared.cfg.delay);
                if since_check >= CHECK_EVERY {
                    since_check = 0;
                    if shared.check_disk(dir) {
                        // Every open file stops where it is.
                        for (key, (_, written)) in files.drain() {
                            shared.mark_short(key, written);
                        }
                    }
                }
                if let Some((file, written)) = files.get_mut(&key) {
                    match file.write_all(&bytes) {
                        Ok(()) => {
                            *written += bytes.len() as u64;
                            since_check += bytes.len() as u64;
                        }
                        Err(e) => {
                            tracing::warn!(file = %key.file_name(), error = %e, "could not write a flow spill file");
                            shared.mark_short(key, *written);
                            files.remove(&key);
                        }
                    }
                }
                shared.release(bytes.len());
            }
            Msg::Close(key) => {
                files.remove(&key);
            }
            Msg::Remove(key) => {
                files.remove(&key);
                remove_quietly(&dir.join(key.file_name()));
                shared
                    .short
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&key);
                if shared.disk_low.load(Ordering::Relaxed) {
                    shared.check_disk(dir);
                }
            }
            Msg::RemoveBelow(below) => {
                files.retain(|key, _| key.id >= below);
                shared
                    .short
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .retain(|key, _| key.id >= below);
                remove_files_below(dir, below);
                if shared.disk_low.load(Ordering::Relaxed) {
                    shared.check_disk(dir);
                }
            }
            Msg::Barrier(done) => {
                let _ = done.send(());
            }
            Msg::Shutdown(ack) => {
                done = Some(ack);
                break;
            }
        }
    }
    // Later messages find no receiver: their bytes go back to the store.
    drop(rx);
    drop(files);
    if let Err(e) = std::fs::remove_dir_all(dir)
        && e.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(error = %e, "could not remove the flow spill folder");
    }
    if let Some(ack) = done {
        let _ = ack.send(());
    }
}

fn remove_quietly(path: &Path) {
    if let Err(e) = std::fs::remove_file(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(error = %e, "could not remove a flow spill file");
    }
}

fn remove_files_below(dir: &Path, below: u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(id) = name.to_str().and_then(id_of_file_name)
            && id < below
        {
            remove_quietly(&entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_come_only_from_ids() {
        assert_eq!(SpillKey::raw(7, Side::Request).file_name(), "7-req");
        assert_eq!(SpillKey::raw(7, Side::Response).file_name(), "7-res");
        assert_eq!(
            SpillKey::decoded(12, Side::Response).file_name(),
            "12-res-decoded"
        );
        assert_eq!(id_of_file_name("12-res-decoded"), Some(12));
        assert_eq!(id_of_file_name("3-req"), Some(3));
        assert_eq!(id_of_file_name("3-other"), None);
        assert_eq!(id_of_file_name("x-req"), None);
    }
}
