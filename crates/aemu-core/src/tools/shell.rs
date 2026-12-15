//! The shell session of a device: one `adb shell -T` per device, kept in
//! `Live::shell`. A Research device's shell is a root shell; a Play Store
//! device's runs as the shell user. It ends when the tool closes, the device
//! stops or disconnects, or the app quits, and its adb child dies with it.

use super::flow::Flow;
use super::{Batch, SHELL_BATCH_MAX, SHELL_BATCH_WAIT, ToolUpdate, device_reset, emit, target};
use crate::state::{SharedCore, ShellHandle, not_running, uerr};
use aemu_adb::LineStream;
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

/// The longest line that can be typed into the shell.
const MAX_LINE_CHARS: usize = 4096;

/// Opens the shell for the `OpenShell` command that got `epoch` and the input
/// queue `input` (see `Live`). A failure drops the queue, so later lines are
/// refused.
pub(crate) async fn open(
    core: &SharedCore,
    id: &str,
    epoch: u64,
    input: mpsc::UnboundedReceiver<String>,
) -> Result<(), UserError> {
    let result = open_session(core, id, epoch, input).await;
    if result.is_err()
        && let Some(l) = core.live().get_mut(id).filter(|l| l.shell_epoch == epoch)
    {
        l.shell_input = None;
    }
    result
}

async fn open_session(
    core: &SharedCore,
    id: &str,
    epoch: u64,
    input: mpsc::UnboundedReceiver<String>,
) -> Result<(), UserError> {
    let t = target(core, id).await?;
    // What the session really is: the header says so, whatever was expected.
    let uid = t.adb.shell(&t.serial, &["id", "-u"]).await.map_err(|e| {
        uerr(
            "Couldn't open the shell",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    let root = uid.trim() == "0";
    let stream = t.adb.shell_session(&t.serial).await.map_err(|e| {
        uerr(
            "Couldn't open the shell",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    // The task waits for the go-ahead, so that it cannot end before it is
    // registered (and then be taken for a stale one).
    let (go_tx, go_rx) = oneshot::channel();
    let task = tokio::spawn(session_task(
        core.clone(),
        id.to_owned(),
        stream,
        input,
        go_rx,
    ));
    let mut live = core.live();
    match live.get_mut(id).filter(|l| l.state == RunState::Running) {
        // A close or a newer open came in meanwhile: this session is not
        // wanted, and its child dies with the task.
        Some(l) if l.shell_epoch != epoch => {
            task.abort();
            Ok(())
        }
        // adbd restarted (a snapshot load) since root was obtained.
        Some(l) if l.generation != t.generation || (t.root && !l.rooted) => {
            task.abort();
            Err(device_reset())
        }
        Some(l) => {
            let handle = ShellHandle {
                task: task.abort_handle(),
            };
            if let Some(old) = l.shell.replace(handle) {
                old.task.abort();
            }
            let _ = go_tx.send(());
            drop(live);
            emit(core, id, ToolUpdate::ShellOpened { root });
            Ok(())
        }
        None => {
            task.abort();
            Err(not_running(id))
        }
    }
}

/// Queues one line of input for the shell (already opening or open). Runs in
/// command order, so lines reach the shell in the order they were typed.
pub(crate) fn queue(core: &SharedCore, id: &str, line: &str) -> Result<(), UserError> {
    if line.chars().count() > MAX_LINE_CHARS || line.contains(['\n', '\r', '\0']) {
        return Err(uerr(
            "Enter one line of at most 4096 characters",
            "Run several commands one after another.",
            "",
        ));
    }
    core.live()
        .get(id)
        .and_then(|l| l.shell_input.as_ref())
        .and_then(|tx| tx.send(line.to_owned()).ok())
        .ok_or_else(|| uerr("The shell isn't open", "Open the shell first.", ""))
}

async fn session_task(
    core: SharedCore,
    id: String,
    mut stream: LineStream,
    mut input: mpsc::UnboundedReceiver<String>,
    go: oneshot::Receiver<()>,
) {
    if go.await.is_err() {
        return;
    }
    let me = tokio::task::id();
    let mut batch = Batch::new(SHELL_BATCH_MAX, SHELL_BATCH_WAIT);
    let mut flow = Flow::new();
    let mut input_open = true;
    loop {
        let due = batch.due().unwrap_or_else(Instant::now);
        tokio::select! {
            line = stream.next_line() => {
                let Some(line) = line else { break };
                if let Some(full) = batch.push(line) {
                    flow.shell(&core, &id, full, false);
                }
            }
            () = tokio::time::sleep_until(due), if batch.due().is_some() => {
                flow.shell(&core, &id, batch.take(), false);
            }
            line = input.recv(), if input_open => {
                // The queue closing (a newer open replaced it) does not end
                // the session; closing it is done by aborting the task.
                let Some(line) = line else { input_open = false; continue };
                // A write that times out kills the session.
                if let Err(e) = stream.send_line(&line).await {
                    tracing::debug!("the shell session ended: {e}");
                    break;
                }
            }
        }
    }
    stream.kill().await;
    flow.shell(&core, &id, batch.take(), true);
    // Only the registered session reports its end: one that was replaced or
    // closed stays silent.
    let current = core.live().get_mut(&id).is_some_and(|l| {
        let mine = l.shell.as_ref().is_some_and(|s| s.task.id() == me);
        if mine {
            // The queue's receiver goes with this task, so later lines are refused.
            l.shell = None;
        }
        mine
    });
    if current {
        emit(&core, &id, ToolUpdate::ShellEnded);
    }
}
