//! The root shell session of a Research device: one `adb shell -T` per
//! device, kept in `Live::shell`. It ends when the tool closes, the device
//! stops or disconnects, or the app quits, and its adb child dies with it.

use super::{Batch, SHELL_BATCH_MAX, SHELL_BATCH_WAIT, ToolUpdate, emit, target};
use crate::state::{SharedCore, ShellHandle, not_running, uerr};
use aemu_adb::LineStream;
use aemu_avd::DeviceKind;
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

/// The longest line that can be typed into the shell.
const MAX_LINE_CHARS: usize = 4096;

/// Opens the shell session (replacing a running one). `Live::shell_opening`
/// was set when the command arrived; it ends here either way.
pub(crate) async fn open(core: &SharedCore, id: &str) -> Result<(), UserError> {
    let result = open_session(core, id).await;
    if let Some(l) = core.live().get_mut(id) {
        l.shell_opening = false;
    }
    result
}

async fn open_session(core: &SharedCore, id: &str) -> Result<(), UserError> {
    let t = target(core, id).await?;
    if t.kind == DeviceKind::PlayStore {
        return Err(uerr(
            "Can't open the shell",
            "The root shell needs a Research device. Play Store devices can't run as root.",
            "",
        ));
    }
    t.require_root()?;
    let stream = t.adb.shell_session(&t.serial).await.map_err(|e| {
        uerr(
            "Couldn't open the shell",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    let (lines_tx, lines_rx) = mpsc::unbounded_channel();
    // The task waits for the go-ahead, so that it cannot end before it is
    // registered (and then be taken for a stale one).
    let (go_tx, go_rx) = oneshot::channel();
    let task = tokio::spawn(session_task(
        core.clone(),
        id.to_owned(),
        stream,
        lines_rx,
        go_rx,
    ));
    let mut live = core.live();
    match live.get_mut(id).filter(|l| l.state == RunState::Running) {
        Some(l) => {
            let handle = ShellHandle {
                lines: lines_tx,
                task: task.abort_handle(),
            };
            if let Some(old) = l.shell.replace(handle) {
                old.task.abort();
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

pub(crate) fn close(core: &SharedCore, id: &str) {
    if let Some(s) = core.live().get_mut(id).and_then(|l| l.shell.take()) {
        s.task.abort();
    }
}

/// How long a line typed right after `OpenShell` waits for the session.
const OPEN_WAIT: Duration = Duration::from_secs(10);

/// Sends one line of input to the open shell. A line that arrives while the
/// shell is still opening waits for it.
pub(crate) async fn send(core: &SharedCore, id: &str, line: &str) -> Result<(), UserError> {
    let not_open = || uerr("The shell isn't open", "Open the shell first.", "");
    let give_up = Instant::now() + OPEN_WAIT;
    loop {
        {
            let live = core.live();
            let entry = live.get(id);
            if let Some(shell) = entry.and_then(|l| l.shell.as_ref()) {
                if line.chars().count() > MAX_LINE_CHARS || line.contains(['\n', '\r', '\0']) {
                    return Err(uerr(
                        "Enter one line of at most 4096 characters",
                        "Run several commands one after another.",
                        "",
                    ));
                }
                return shell.lines.send(line.to_owned()).map_err(|_| not_open());
            }
            if !entry.is_some_and(|l| l.shell_opening) || Instant::now() >= give_up {
                return Err(not_open());
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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
    loop {
        let due = batch.due().unwrap_or_else(Instant::now);
        tokio::select! {
            line = stream.next_line() => {
                let Some(line) = line else { break };
                if let Some(full) = batch.push(line) {
                    emit(&core, &id, ToolUpdate::Shell(full));
                }
            }
            () = tokio::time::sleep_until(due), if batch.due().is_some() => {
                emit(&core, &id, ToolUpdate::Shell(batch.take()));
            }
            line = input.recv() => {
                let Some(line) = line else { break };
                // A write that times out kills the session.
                if let Err(e) = stream.send_line(&line).await {
                    tracing::debug!("the shell session ended: {e}");
                    break;
                }
            }
        }
    }
    stream.kill().await;
    let rest = batch.take();
    if !rest.is_empty() {
        emit(&core, &id, ToolUpdate::Shell(rest));
    }
    // Only the registered session reports its end: one that was replaced or
    // closed stays silent.
    let current = core.live().get_mut(&id).is_some_and(|l| {
        l.shell.as_ref().is_some_and(|s| s.task.id() == me) && l.shell.take().is_some()
    });
    if current {
        emit(&core, &id, ToolUpdate::ShellEnded);
    }
}
