//! The shell sessions of a device: up to [`MAX_SHELLS`] `adb shell -t -t`
//! children, each on its own local pseudo-terminal (see
//! `aemu_adb::PtySession`), kept in `Live::shells` by [`ShellId`]. The bytes
//! go to the UI's terminal unparsed. A Research device's shell is a root
//! shell; a Play Store device's runs as the shell user. A session ends when
//! the UI closes it, the device stops or disconnects, or the app quits, and
//! its adb child dies with it; closing one session never touches another.

use super::flow::Flow;
use super::{ToolUpdate, device_reset, emit, target};
use crate::state::{SharedCore, ShellHandle, not_running, uerr};
use aemu_adb::{MAX_WRITE, PtySession, WriteStatus};
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use tokio::sync::{mpsc, oneshot};

/// The most shell sessions per device.
pub const MAX_SHELLS: usize = 4;

/// Which of a device's shell sessions (the Shell tab's session tabs) a
/// command or update is about: `0..MAX_SHELLS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct ShellId(pub u8);

impl ShellId {
    /// Session `n`, if it is within [`MAX_SHELLS`].
    pub fn new(n: u8) -> Option<ShellId> {
        (usize::from(n) < MAX_SHELLS).then_some(ShellId(n))
    }
}

/// The refusal of a session past [`MAX_SHELLS`].
pub(crate) fn too_many() -> UserError {
    uerr(
        "Close a session first",
        "A device has at most 4 shell sessions.",
        "",
    )
}

/// What the UI sends into a session, in the order it was sent.
#[derive(Debug)]
pub(crate) enum ShellMsg {
    Input(Vec<u8>),
    Resize(u16, u16),
}

/// The most output bytes joined into one update.
const COALESCE_MAX: usize = 64 * 1024;

/// What an open is for: the session, the epoch `OpenShell` got and the
/// caller's own number for it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Opening {
    pub session: ShellId,
    pub epoch: u64,
    pub request: u64,
}

/// Opens session `o.session` for the `OpenShell` command that got `o.epoch`
/// and the input queue `input` (see `Live`), at `size` (rows, columns). A
/// failure drops the queue, so later input is refused.
pub(crate) async fn open(
    core: &SharedCore,
    id: &str,
    o: Opening,
    input: mpsc::UnboundedReceiver<ShellMsg>,
    size: (u16, u16),
) -> Result<(), UserError> {
    let result = open_session(core, id, o, input, size).await;
    if result.is_err()
        && let Some(slot) = core
            .live()
            .get_mut(id)
            .and_then(|l| l.shell_mut(o.session))
            .filter(|s| s.epoch == o.epoch)
    {
        slot.input = None;
    }
    result
}

async fn open_session(
    core: &SharedCore,
    id: &str,
    o: Opening,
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
        o,
        stream,
        input,
        go_rx,
    ));
    let mut live = core.live();
    let Some(l) = live.get_mut(id).filter(|l| l.state == RunState::Running) else {
        task.abort();
        return Err(not_running(id));
    };
    let stale_generation = l.generation != t.generation || (t.root && !l.rooted);
    let Some(slot) = l.shell_mut(o.session) else {
        task.abort();
        return Err(too_many());
    };
    // A close or a newer open of this session came in meanwhile: this one
    // is not wanted, and its child dies with the task.
    if slot.epoch != o.epoch {
        task.abort();
        return Ok(());
    }
    // adbd restarted (a snapshot load) since root was obtained.
    if stale_generation {
        task.abort();
        return Err(device_reset());
    }
    let handle = ShellHandle {
        task: task.abort_handle(),
    };
    if let Some(old) = slot.handle.replace(handle) {
        old.task.abort();
    }
    drop(live);
    // Before the go-ahead: the session's first output follows this.
    emit(
        core,
        id,
        ToolUpdate::ShellOpened {
            session: o.session,
            root,
            epoch: o.epoch,
            request: o.request,
        },
    );
    let _ = go_tx.send(());
    Ok(())
}

/// Queues typed bytes for session `session` (already opening or open). Runs
/// in command order, so input reaches the shell in the order it was typed.
pub(crate) fn queue_input(
    core: &SharedCore,
    id: &str,
    session: ShellId,
    bytes: &[u8],
) -> Result<(), UserError> {
    if bytes.len() > MAX_WRITE {
        return Err(uerr(
            "That's too much to send at once",
            "Send it in smaller parts.",
            "",
        ));
    }
    core.live()
        .get(id)
        .and_then(|l| l.shell(session))
        .and_then(|s| s.input.as_ref())
        .and_then(|tx| tx.send(ShellMsg::Input(bytes.to_vec())).ok())
        .ok_or_else(|| uerr("The shell isn't open", "Open the shell first.", ""))
}

/// Queues a terminal resize of session `session`, in order with its input.
/// Nothing to do (and nothing to report) when that session isn't open.
pub(crate) fn queue_resize(core: &SharedCore, id: &str, session: ShellId, rows: u16, cols: u16) {
    if let Some(tx) = core
        .live()
        .get(id)
        .and_then(|l| l.shell(session))
        .and_then(|s| s.input.as_ref())
    {
        let _ = tx.send(ShellMsg::Resize(rows, cols));
    }
}

async fn session_task(
    core: SharedCore,
    id: String,
    o: Opening,
    mut stream: PtySession,
    mut input: mpsc::UnboundedReceiver<ShellMsg>,
    go: oneshot::Receiver<()>,
) {
    if go.await.is_err() {
        return;
    }
    let Opening { session, epoch, .. } = o;
    let me = tokio::task::id();
    // Each session has its own flow control (and so its own cap).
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
                flow.shell_bytes(&core, &id, session, epoch, bytes, false);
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
                                    emit(&core, &id, ToolUpdate::ShellRecovered { session, epoch });
                                }
                            }
                            Ok(WriteStatus::Stalled) => {
                                if !stalled {
                                    stalled = true;
                                    emit(&core, &id, ToolUpdate::ShellStalled { session, epoch });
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
    flow.shell_bytes(&core, &id, session, epoch, Vec::new(), true);
    // Only the registered session reports its end: one that was replaced or
    // closed stays silent.
    let current = core
        .live()
        .get_mut(&id)
        .and_then(|l| l.shell_mut(session))
        .is_some_and(|slot| {
            let mine = slot.handle.as_ref().is_some_and(|s| s.task.id() == me);
            if mine {
                // The queue's receiver goes with this task, so later input
                // is refused.
                slot.handle = None;
            }
            mine
        });
    if current {
        emit(&core, &id, ToolUpdate::ShellEnded { session, epoch });
    }
}
