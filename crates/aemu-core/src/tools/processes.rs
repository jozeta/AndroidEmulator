//! The process list and stopping a process (root only).

use super::{ToolUpdate, target};
use crate::state::{SharedCore, uerr};
use aemu_sdk::UserError;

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

/// Sends `kill` to a process (Research devices), then answers with the new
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
    t.adb.kill_process(&t.serial, pid).await.map_err(|e| {
        uerr(
            format!("Couldn't stop process {pid}"),
            "It may have ended already. Refresh the list.",
            e.to_string(),
        )
    })?;
    let mut updates = vec![ToolUpdate::Done(format!("Stopped process {pid}"))];
    match t.adb.processes(&t.serial).await {
        Ok(list) => updates.push(ToolUpdate::Processes(list)),
        Err(e) => tracing::debug!("could not refresh the process list: {e}"),
    }
    Ok(updates)
}
