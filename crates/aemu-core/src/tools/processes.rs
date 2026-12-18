//! The process list and stopping a process (root only).

use super::{ToolUpdate, target};
use crate::state::{SharedCore, uerr};
use aemu_adb::KillOutcome;
use aemu_sdk::UserError;
use std::time::Duration;

/// How long a process gets to end after SIGTERM before SIGKILL.
const KILL_GRACE: Duration = Duration::from_secs(2);

pub(crate) async fn list(core: &SharedCore, id: &str) -> Result<Vec<ToolUpdate>, UserError> {
    let t = target(core, id).await?;
    let list = t.adb.processes(&t.serial).await.map_err(|e| {
        uerr(
            "Couldn't list the processes",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    Ok(vec![ToolUpdate::Processes(list)])
}

/// Sends SIGTERM to a process, SIGKILL if it is still there after two seconds, (Research devices), then answers with the new
/// list. Process 0 and 1 (init) are never signalled.
pub(crate) async fn kill(
    core: &SharedCore,
    id: &str,
    pid: u32,
) -> Result<Vec<ToolUpdate>, UserError> {
    let t = target(core, id).await?;
    t.require_root()?;
    if pid <= 1 {
        return Err(uerr(
            "That process can't be stopped",
            "Choose another process.",
            "",
        ));
    }
    let outcome = t
        .adb
        .terminate_process(&t.serial, pid, KILL_GRACE)
        .await
        .map_err(|e| {
            uerr(
                format!("Couldn't stop process {pid}"),
                "It may have ended already. Refresh the list.",
                e.to_string(),
            )
        })?;
    let says = match outcome {
        KillOutcome::Stopped => ToolUpdate::Done(format!("Stopped process {pid}")),
        KillOutcome::Forced => ToolUpdate::Done(format!(
            "Stopped process {pid} (it ignored the normal stop, so it was forced)"
        )),
        KillOutcome::StillRunning => ToolUpdate::Failed(uerr(
            format!("Process {pid} didn't stop"),
            "The system may have restarted it, or it can't be stopped.",
            "",
        )),
    };
    let mut updates = vec![says];
    match t.adb.processes(&t.serial).await {
        Ok(list) => updates.push(ToolUpdate::Processes(list)),
        Err(e) => tracing::debug!("could not refresh the process list: {e}"),
    }
    Ok(updates)
}

/// What process `pid` has open (command line, owner, parent, sockets, files),
/// from one device script. A device that doesn't let the shell read the
/// process's files still answers, with a note.
pub(crate) async fn detail(
    core: &SharedCore,
    id: &str,
    pid: u32,
) -> Result<Vec<ToolUpdate>, UserError> {
    if !(1..=aemu_adb::MAX_PID).contains(&pid) {
        return Err(uerr(
            "That process can't be looked at",
            "Choose another process.",
            "",
        ));
    }
    let t = target(core, id).await?;
    let marker = super::files::fresh_marker();
    let detail = t
        .adb
        .process_detail(&t.serial, pid, &marker)
        .await
        .map_err(|e| {
            uerr(
                format!("Couldn't read process {pid}"),
                "It may have ended already. Refresh the list.",
                e.to_string(),
            )
        })?;
    Ok(vec![ToolUpdate::ProcessDetail(Box::new(detail))])
}

/// The properties of process `pid` (state, owner, times, memory, SELinux
/// context, executable, working directory, root), from one device script.
/// Fields the device doesn't show the shell (no root) stay empty.
pub(crate) async fn properties(
    core: &SharedCore,
    id: &str,
    pid: u32,
) -> Result<Vec<ToolUpdate>, UserError> {
    if !(1..=aemu_adb::MAX_PID).contains(&pid) {
        return Err(uerr(
            "That process can't be looked at",
            "Choose another process.",
            "",
        ));
    }
    let t = target(core, id).await?;
    let marker = super::files::fresh_marker();
    let props = t
        .adb
        .process_properties(&t.serial, pid, &marker)
        .await
        .map_err(|e| {
            uerr(
                format!("Couldn't read the properties of process {pid}"),
                "It may have ended already. Refresh the list.",
                e.to_string(),
            )
        })?;
    Ok(vec![ToolUpdate::ProcessProperties(Box::new(props))])
}
