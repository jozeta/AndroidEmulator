//! The shell session of a device: one `adb shell -t -t` per device on a local
//! pseudo-terminal (see `aemu_adb::PtySession`), kept in `Live::shell`. The
//! bytes go to the UI's terminal unparsed. A Research device's shell is a
//! root shell; a Play Store device's runs as the shell user. It ends when the
//! tool closes, the device stops or disconnects, or the app quits, and its
//! adb child dies with it.

use super::flow::Flow;
use super::{ToolUpdate, device_reset, emit, target};
use crate::state::{SharedCore, ShellHandle, not_running, uerr};
use aemu_adb::{MAX_WRITE, PtySession, WriteStatus};
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use tokio::sync::{mpsc, oneshot};

/// What the UI sends into a session, in the order it was sent.
#[derive(Debug)]
pub(crate) enum ShellMsg {
    Input(Vec<u8>),
    Resize(u16, u16),
}

/// The most output bytes joined into one update.
const COALESCE_MAX: usize = 64 * 1024;

/// Opens the shell for the `OpenShell` command that got `epoch` and the input
/// queue `input` (see `Live`), at `size` (rows, columns). A failure drops the
/// queue, so later input is refused.
pub(crate) async fn open(
    core: &SharedCore,
    id: &str,
    epoch: u64,
    request: u64,
    input: mpsc::UnboundedReceiver<ShellMsg>,
    size: (u16, u16),
) -> Result<(), UserError> {
    let result = open_session(core, id, epoch, request, input, size).await;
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
    request: u64,
    input: mpsc::UnboundedReceiver<ShellMsg>,
    (rows, cols): (u16, u16),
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
    let stream = t.adb.shell_pty(&t.serial, rows, cols).await.map_err(|e| {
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
        epoch,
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
            drop(live);
            // Before the go-ahead: the session's first output follows this.
            emit(
                core,
                id,
                ToolUpdate::ShellOpened {
                    root,
                    epoch,
                    request,
                },
            );
            let _ = go_tx.send(());
            Ok(())
        }
        None => {
            task.abort();
            Err(not_running(id))
        }
    }
}

/// Queues typed bytes for the shell (already opening or open). Runs in
/// command order, so input reaches the shell in the order it was typed.
pub(crate) fn queue_input(core: &SharedCore, id: &str, bytes: &[u8]) -> Result<(), UserError> {
    if bytes.len() > MAX_WRITE {
        return Err(uerr(
            "That's too much to send at once",
            "Send it in smaller parts.",
            "",
        ));
    }
    core.live()
        .get(id)
        .and_then(|l| l.shell_input.as_ref())
        .and_then(|tx| tx.send(ShellMsg::Input(bytes.to_vec())).ok())
        .ok_or_else(|| uerr("The shell isn't open", "Open the shell first.", ""))
}

/// Queues a terminal resize, in order with the input. Nothing to do (and
/// nothing to report) when no shell is open.
pub(crate) fn queue_resize(core: &SharedCore, id: &str, rows: u16, cols: u16) {
    if let Some(tx) = core.live().get(id).and_then(|l| l.shell_input.as_ref()) {
        let _ = tx.send(ShellMsg::Resize(rows, cols));
    }
}

async fn session_task(
    core: SharedCore,
    id: String,
    epoch: u64,
    mut stream: PtySession,
    mut input: mpsc::UnboundedReceiver<ShellMsg>,
    go: oneshot::Receiver<()>,
) {
    if go.await.is_err() {
        return;
    }
    let me = tokio::task::id();
    let mut flow = Flow::new_bytes();
    let mut input_open = true;
    let mut stalled = false;
    loop {
        tokio::select! {
            chunk = stream.next_chunk() => {
                let Some(mut bytes) = chunk else { break };
                // Whatever else is already waiting goes in the same update.
                while bytes.len() < COALESCE_MAX
                    && let Some(more) = stream.try_chunk()
                {
                    bytes.extend_from_slice(&more);
                }
                flow.shell_bytes(&core, &id, epoch, bytes, false);
            }
            msg = input.recv(), if input_open => {
                // The queue closing (a newer open replaced it) does not end
                // the session; closing it is done by aborting the task.
                let Some(msg) = msg else { input_open = false; continue };
                match msg {
                    ShellMsg::Input(bytes) => {
                        // A shell that stops reading has its input dropped
                        // (said once); one that stays stuck ends the session.
                        match stream.write(&bytes).await {
                            Ok(WriteStatus::Written) => {
                                if std::mem::take(&mut stalled) {
                                    emit(&core, &id, ToolUpdate::ShellRecovered { epoch });
                                }
                            }
                            Ok(WriteStatus::Stalled) => {
                                if !stalled {
                                    stalled = true;
                                    emit(&core, &id, ToolUpdate::ShellStalled { epoch });
                                }
                            }
                            Err(e) => {
                                tracing::debug!("the shell session ended: {e}");
                                break;
                            }
                        }
                    }
                    ShellMsg::Resize(rows, cols) => {
                        if let Err(e) = stream.resize(rows, cols) {
                            tracing::debug!("the terminal couldn't be resized: {e}");
                        }
                    }
                }
            }
        }
    }
    stream.kill().await;
    flow.shell_bytes(&core, &id, epoch, Vec::new(), true);
    // Only the registered session reports its end: one that was replaced or
    // closed stays silent.
    let current = core.live().get_mut(&id).is_some_and(|l| {
        let mine = l.shell.as_ref().is_some_and(|s| s.task.id() == me);
        if mine {
            // The queue's receiver goes with this task, so later input is refused.
            l.shell = None;
        }
        mine
    });
    if current {
        emit(&core, &id, ToolUpdate::ShellEnded { epoch });
    }
}
