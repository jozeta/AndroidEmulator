//! Live logcat and saving the log. The stream is one task per device, kept in
//! `Live::logcat`: it ends when the tool closes, the device stops or
//! disconnects, or the app quits, and its adb child dies with it.

use super::files::{RemoveOnDrop, ensure_exports, reserve};
use super::{Batch, LOG_BATCH_MAX, LOG_BATCH_WAIT, ToolUpdate, device_reset, emit, target};
use crate::media::{safe_file_name, timestamp};
use crate::state::{SharedCore, not_running, uerr};
use aemu_adb::{Adb, AdbError, LineStream, ProcessInfo, parse_threadtime};
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior};

/// How often the process names are refreshed.
const NAMES_EVERY: Duration = Duration::from_secs(2);
/// The biggest log that is saved to a file (the UI checks it too, before it
/// builds the text).
pub const MAX_SAVED_LOG_BYTES: usize = 64 * 1024 * 1024;

/// Why a log of `bytes` bytes isn't saved.
pub fn log_too_big(bytes: usize) -> UserError {
    uerr(
        "The log is too big to save",
        "Clear the log and save a smaller part.",
        format!("{bytes} bytes"),
    )
}

/// Starts logcat for the start command that got `epoch` (see `Live`).
pub(crate) async fn start(core: &SharedCore, id: &str, epoch: u64) -> Result<(), UserError> {
    let t = target(core, id).await?;
    let stream = t.adb.logcat(&t.serial).await.map_err(|e| {
        uerr(
            "Couldn't start logcat",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    // The task waits for the go-ahead, so that it cannot end before it is
    // registered (and then be taken for a stale one).
    let (go_tx, go_rx) = oneshot::channel();
    let generation = t.generation;
    let task = tokio::spawn(stream_task(
        core.clone(),
        id.to_owned(),
        t.adb,
        t.serial,
        stream,
        go_rx,
    ));
    let mut live = core.live();
    match live.get_mut(id).filter(|l| l.state == RunState::Running) {
        // A stop or a newer start came in meanwhile: this stream is not
        // wanted, and its child dies with the task.
        Some(l) if l.logcat_epoch != epoch => {
            task.abort();
            Ok(())
        }
        // adbd restarted (a snapshot load) since the target was taken.
        Some(l) if l.generation != generation => {
            task.abort();
            Err(device_reset())
        }
        Some(l) => {
            if let Some(old) = l.logcat.replace(task.abort_handle()) {
                old.abort();
            }
            let _ = go_tx.send(());
            Ok(())
        }
        None => {
            task.abort();
            Err(not_running(id))
        }
    }
}

type Names = HashMap<u32, String>;

fn names_of(list: Vec<ProcessInfo>) -> Names {
    list.into_iter().map(|p| (p.pid, p.name)).collect()
}

async fn stream_task(
    core: SharedCore,
    id: String,
    adb: Adb,
    serial: String,
    mut stream: LineStream,
    go: oneshot::Receiver<()>,
) {
    if go.await.is_err() {
        return;
    }
    let me = tokio::task::id();
    // The first lines are the backlog: have the names ready for them.
    let mut names = adb
        .processes(&serial)
        .await
        .map(names_of)
        .unwrap_or_default();
    let mut every = tokio::time::interval_at(Instant::now() + NAMES_EVERY, NAMES_EVERY);
    every.set_missed_tick_behavior(MissedTickBehavior::Delay);
    type Refresh<'a> =
        Pin<Box<dyn Future<Output = Result<Vec<ProcessInfo>, AdbError>> + Send + 'a>>;
    let mut refresh: Option<Refresh<'_>> = None;
    let mut batch = Batch::new(LOG_BATCH_MAX, LOG_BATCH_WAIT);
    loop {
        let due = batch.due().unwrap_or_else(Instant::now);
        tokio::select! {
            line = stream.next_line() => {
                let Some(line) = line else { break };
                // Banners ("--------- beginning of main") and anything else
                // that isn't a threadtime line are dropped.
                if let Some(mut parsed) = parse_threadtime(&line) {
                    parsed.process = names.get(&parsed.pid).cloned();
                    if let Some(full) = batch.push(parsed) {
                        emit(&core, &id, ToolUpdate::Logcat(full));
                    }
                }
            }
            () = tokio::time::sleep_until(due), if batch.due().is_some() => {
                emit(&core, &id, ToolUpdate::Logcat(batch.take()));
            }
            _ = every.tick(), if refresh.is_none() => {
                refresh = Some(Box::pin(adb.processes(&serial)));
            }
            result = async {
                match refresh.as_mut() {
                    Some(f) => f.await,
                    None => std::future::pending().await,
                }
            }, if refresh.is_some() => {
                refresh = None;
                match result {
                    Ok(list) => names = names_of(list),
                    Err(e) => tracing::debug!("could not refresh process names: {e}"),
                }
            }
        }
    }
    let rest = batch.take();
    if !rest.is_empty() {
        emit(&core, &id, ToolUpdate::Logcat(rest));
    }
    // Only a stream that is still the registered one reports its end: one
    // that was replaced or closed stays silent.
    let current = core.live().get_mut(&id).is_some_and(|l| {
        l.logcat.as_ref().is_some_and(|h| h.id() == me) && l.logcat.take().is_some()
    });
    if current {
        emit(&core, &id, ToolUpdate::LogcatEnded);
    }
}

/// Writes `text` to a new file in the exports folder. Needs no running device.
pub(crate) async fn save(
    core: &SharedCore,
    id: &str,
    text: String,
) -> Result<ToolUpdate, UserError> {
    let fail = |e: String| {
        uerr(
            "Couldn't save the log",
            "Check that your Downloads folder is writable.",
            e,
        )
    };
    if text.len() > MAX_SAVED_LOG_BYTES {
        return Err(log_too_big(text.len()));
    }
    let dir = ensure_exports(core)?;
    let name = format!(
        "{}.txt",
        safe_file_name(&format!("{id}-logcat-{}", timestamp()))
    );
    let path = reserve(&dir, &name, false).map_err(|e| fail(e.to_string()))?;
    let mut cleanup = RemoveOnDrop::new(&path);
    let target = path.clone();
    tokio::task::spawn_blocking(move || std::fs::write(target, text))
        .await
        .map_err(|e| fail(e.to_string()))?
        .map_err(|e| fail(e.to_string()))?;
    cleanup.disarm();
    Ok(ToolUpdate::Saved {
        what: "Logcat".into(),
        path,
    })
}
