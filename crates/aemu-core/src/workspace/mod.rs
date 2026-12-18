//! Assessment workspaces: one folder per assessment holding a device's
//! manifest, its traffic, captures, scripts and notes, and a bundle form to
//! move one between machines. `model` is the data model, `store` keeps the
//! folders; this module answers the UI's workspace commands.

mod bundle;
mod import;
mod model;
mod parts;
mod plan;
mod reopen;
mod store;

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;

use aemu_sdk::UserError;
use time::OffsetDateTime;

use crate::Event;
use crate::state::{Core, SharedCore, uerr};

pub use bundle::{ExportOptions, ExportPreview};
pub use import::{ImportReport, MAX_CAPTURE_BYTES};
pub use model::*;
pub(crate) use parts::{CAPTURES_DIR, flows_changed};
pub use parts::{SaveReport, UnsavedCounts};
pub use plan::{
    AvdFacts, CaVariants, DeviceMatch, IDENTITY_INSTALLS_CA, PROXY_INSTALLS_CA, ReopenDetails,
    ReopenFacts, ReopenPlan, ReopenStep, StepKind, build_plan, install_step_for, proxy_step_for,
};
pub(crate) use reopen::CancelReason;
pub use reopen::{REOPEN_BOOT_LIMIT, REOPEN_FAILED, REOPEN_PLAN_FAILED, StepState};
pub use store::*;

/// A workspace as the library shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkspaceSummary {
    pub id: String,
    /// Empty for a damaged workspace.
    pub name: String,
    pub device: Option<DeviceRef>,
    /// Whether the recorded device exists on this computer.
    pub device_present: bool,
    /// The AVD id of the device it is open on.
    pub open_on: Option<String>,
    pub traffic_parts: usize,
    pub captures: usize,
    /// The folder's size on disk.
    pub bytes: u64,
    pub updated: Option<OffsetDateTime>,
    pub imported: bool,
    pub damaged: bool,
}

/// A workspace command (`Command::Workspace`). Answered with
/// `Event::Workspaces` after every change (and for `List`),
/// `Event::WorkspaceNotes` after `SetNotes`, or `Event::Error`.
#[derive(Clone)]
pub enum WorkspaceCommand {
    /// Send the list again.
    List,
    /// Make a workspace; with a device, it records the device's facts, its
    /// certificate identity, whether the CA is installed and its proxy is
    /// on, and the current proxy, rules and Intercept settings.
    Create {
        name: String,
        device: Option<String>,
        snapshot: Option<String>,
    },
    Rename {
        id: String,
        name: String,
    },
    /// Refused while the workspace is open on a device.
    Delete(String),
    /// Save the notes (cut at `MAX_NOTES_BYTES`); moves the workspace's
    /// `updated` (the list is not sent again).
    SetNotes {
        id: String,
        text: String,
    },
    /// Save device `device`'s new flows, traces and captures into the
    /// workspace open on it (answered with `Event::WorkspaceSaved`).
    Save {
        device: String,
    },
    /// Remove part `part` (`t-…` or `c-…`) and its file.
    RemovePart {
        id: String,
        part: String,
    },
    /// Add the session file `src` as a traffic part.
    AddTrafficFile {
        id: String,
        src: PathBuf,
    },
    /// Show traffic part `part` as the session (answered as Open session
    /// is, with `Event::SessionLoaded`).
    OpenTraffic {
        id: String,
        part: String,
    },
    /// What an export of workspace `id` would hold (answered with
    /// `Event::WorkspaceExportPreview`).
    ExportPreview(String),
    /// Export workspace `id` to the new file `dest` (answered with
    /// `Event::WorkspaceProgress`, then `Event::Saved`).
    Export {
        id: String,
        options: ExportOptions,
        dest: PathBuf,
    },
    /// Import the file `src` as a new workspace, by its extension: a
    /// bundle (`.aemuworkspace`) or a traffic recording (`.aemutraffic`)
    /// (answered with `Event::WorkspaceImported`, then `Event::Workspaces`).
    Import(PathBuf),
    /// What opening workspace `id` on device `target` (or on its recorded
    /// device) would do (answered with `Event::WorkspacePlan`, which
    /// carries `seq` back: replies may come in any order).
    Plan {
        id: String,
        target: Option<String>,
        seq: u64,
    },
    /// Open workspace `id` on device `target` (or its recorded device):
    /// the plan is made again from the current facts, and of its steps only
    /// those in `choices` (the user's ticks) that it still allows run, in
    /// its order (each answered with `Event::WorkspaceStep`). Refused while
    /// the workspace is open on a device or the device has another one
    /// open; with a device, the link is made first
    /// (`Event::WorkspaceOpened`).
    Reopen {
        id: String,
        target: Option<String>,
        choices: Vec<StepKind>,
    },
    /// End the link of the workspace open on device `device`
    /// (`Event::WorkspaceClosed`).
    Close {
        device: String,
    },
}

/// Notes text in an event: `Debug` shows its length only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NotesText(pub String);

impl fmt::Debug for NotesText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

impl PartialEq<str> for NotesText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for NotesText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl std::ops::Deref for NotesText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

/// Lengths only for the texts the user typed.
impl fmt::Debug for WorkspaceCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = |s: &str| format!("<{} bytes>", s.len());
        match self {
            WorkspaceCommand::List => f.write_str("List"),
            WorkspaceCommand::Create {
                name,
                device,
                snapshot,
            } => f
                .debug_struct("Create")
                .field("name", &len(name))
                .field("device", &device.as_deref().map(len))
                .field("snapshot", &snapshot.as_deref().map(len))
                .finish(),
            WorkspaceCommand::Rename { id, name } => f
                .debug_struct("Rename")
                .field("id", &len(id))
                .field("name", &len(name))
                .finish(),
            WorkspaceCommand::Delete(id) => f.debug_tuple("Delete").field(&len(id)).finish(),
            WorkspaceCommand::SetNotes { id, text } => f
                .debug_struct("SetNotes")
                .field("id", &len(id))
                .field("text", &len(text))
                .finish(),
            WorkspaceCommand::Save { device } => f
                .debug_struct("Save")
                .field("device", &len(device))
                .finish(),
            WorkspaceCommand::RemovePart { id, part } => f
                .debug_struct("RemovePart")
                .field("id", &len(id))
                .field("part", &len(part))
                .finish(),
            WorkspaceCommand::AddTrafficFile { id, src } => f
                .debug_struct("AddTrafficFile")
                .field("id", &len(id))
                .field("src", &format!("<{} bytes>", src.as_os_str().len()))
                .finish(),
            WorkspaceCommand::OpenTraffic { id, part } => f
                .debug_struct("OpenTraffic")
                .field("id", &len(id))
                .field("part", &len(part))
                .finish(),
            WorkspaceCommand::ExportPreview(id) => {
                f.debug_tuple("ExportPreview").field(&len(id)).finish()
            }
            WorkspaceCommand::Export { id, options, dest } => f
                .debug_struct("Export")
                .field("id", &len(id))
                .field("traffic", &options.traffic.len())
                .field("captures", &options.captures.len())
                .field("notes", &options.notes)
                .field("secret_rules", &options.secret_rules)
                .field("dest", &format!("<{} bytes>", dest.as_os_str().len()))
                .finish(),
            WorkspaceCommand::Import(src) => f
                .debug_tuple("Import")
                .field(&format!("<{} bytes>", src.as_os_str().len()))
                .finish(),
            WorkspaceCommand::Plan { id, target, seq } => f
                .debug_struct("Plan")
                .field("id", &len(id))
                .field("target", &target.as_deref().map(len))
                .field("seq", seq)
                .finish(),
            WorkspaceCommand::Reopen {
                id,
                target,
                choices,
            } => f
                .debug_struct("Reopen")
                .field("id", &len(id))
                .field("target", &target.as_deref().map(len))
                .field("choices", &choices.len())
                .finish(),
            WorkspaceCommand::Close { device } => f
                .debug_struct("Close")
                .field("device", &len(device))
                .finish(),
        }
    }
}

/// Handles a workspace command in the background (file work on a blocking
/// thread); a failure becomes `Event::Error`, except a reopen's, which its
/// `Event::WorkspaceReopenEnded` carries.
pub(crate) fn handle(core: &SharedCore, cmd: WorkspaceCommand) {
    // A reopen's ticket is taken now, before the task: a close or stop
    // handled right after this command still reaches it.
    let is_reopen = matches!(cmd, WorkspaceCommand::Reopen { .. });
    let ticket = is_reopen.then(|| core.open_workspaces.reopens.ticket());
    let c = core.clone();
    tokio::spawn(async move {
        if let Err(e) = run_ticketed(&c, cmd, ticket).await
            && !is_reopen
        {
            c.error(e);
        }
    });
}

/// A user-facing error for a refused workspace action.
fn werr(title: &str, e: &WorkspaceError) -> UserError {
    uerr(title, e.to_string(), "")
}

/// Runs `f` with the core on a blocking thread.
async fn blocking<T: Send + 'static>(
    core: &SharedCore,
    f: impl FnOnce(&Core) -> Result<T, WorkspaceError> + Send + 'static,
) -> Result<T, WorkspaceError> {
    let c = core.clone();
    tokio::task::spawn_blocking(move || f(&c))
        .await
        .unwrap_or_else(|e| Err(WorkspaceError::Io(e.to_string())))
}

#[cfg(test)]
async fn run(core: &SharedCore, cmd: WorkspaceCommand) -> Result<(), UserError> {
    run_ticketed(core, cmd, None).await
}

/// Runs a workspace command, with a reopen's ticket when [`handle`] took one.
async fn run_ticketed(
    core: &SharedCore,
    cmd: WorkspaceCommand,
    ticket: Option<Result<reopen::ReopenTicket, WorkspaceError>>,
) -> Result<(), UserError> {
    match cmd {
        WorkspaceCommand::List => {}
        WorkspaceCommand::Create {
            name,
            device,
            snapshot,
        } => {
            let title = "Couldn't create the workspace";
            let settings = core.settings();
            let proxy_on = device
                .as_deref()
                .is_some_and(|d| crate::proxy::is_on(core, d));
            let identity_id = device
                .as_deref()
                .and_then(|d| crate::certs::identity_for(&settings, d))
                .map(str::to_owned);
            let identity = match identity_id {
                Some(id) => crate::certs::store(core, move |s| Ok(identity_of(s, &id)))
                    .await
                    .map_err(|e| {
                        uerr(
                            title,
                            "The certificate identities couldn't be read; check them under \
                             Certificates, then try again.",
                            e.to_string(),
                        )
                    })?
                    .map_err(|e| werr(title, &e))?,
                None => None,
            };
            blocking(core, move |c| {
                let avds = match device {
                    Some(_) => aemu_avd::list_avds(&c.paths.avd_home),
                    None => Vec::new(),
                };
                let init = new_workspace_from(
                    &settings,
                    &avds,
                    device.as_deref(),
                    snapshot,
                    proxy_on,
                    identity,
                )?;
                c.workspaces.create(&name, init).map(drop)
            })
            .await
            .map_err(|e| werr(title, &e))?;
        }
        WorkspaceCommand::Rename { id, name } => {
            blocking(core, move |c| c.workspaces.rename(&parse_id(&id)?, &name))
                .await
                .map_err(|e| werr("Couldn't rename the workspace", &e))?;
        }
        WorkspaceCommand::Delete(id) => {
            blocking(core, move |c| {
                c.workspaces
                    .delete_closed(&parse_id(&id)?, &c.open_workspaces)
            })
            .await
            .map_err(|e| werr("Couldn't delete the workspace", &e))?;
        }
        WorkspaceCommand::SetNotes { id, text } => {
            let (id, text, cut) = blocking(core, move |c| {
                let wid = parse_id(&id)?;
                let cut = c.workspaces.set_notes(&wid, &text)?;
                Ok((id, c.workspaces.notes(&wid)?, cut))
            })
            .await
            .map_err(|e| werr("Couldn't save the notes", &e))?;
            core.emit(Event::WorkspaceNotes {
                id,
                text: NotesText(text),
                cut,
            });
            // Only `updated` changed: the list is refreshed when next sent.
            return Ok(());
        }
        WorkspaceCommand::Save { device } => {
            let report = parts::save_parts(core, &device, aemu_platform::free_space).await?;
            core.emit(Event::WorkspaceSaved {
                device: device.clone(),
                report,
            });
            parts::send_unsaved(core, device);
        }
        WorkspaceCommand::RemovePart { id, part } => {
            blocking(core, move |c| {
                parts::remove_part(&c.workspaces, &parse_id(&id)?, &part)
            })
            .await
            .map_err(|e| werr("Couldn't remove the part", &e))?;
        }
        WorkspaceCommand::AddTrafficFile { id, src } => {
            blocking(core, move |c| {
                parts::add_traffic_file(&c.workspaces, &parse_id(&id)?, &src, &c.paths.tmp)
                    .map(drop)
            })
            .await
            .map_err(|e| werr("Couldn't add the traffic recording", &e))?;
        }
        WorkspaceCommand::OpenTraffic { id, part } => {
            let wid = parse_id(&id).map_err(|e| werr("Couldn't open the traffic recording", &e))?;
            show_traffic(core, &wid, &part).await?;
            return Ok(());
        }
        WorkspaceCommand::ExportPreview(id) => {
            let preview = blocking(core, {
                let id = id.clone();
                move |c| bundle::export_preview(&c.workspaces, &parse_id(&id)?, &c.paths.avd_home)
            })
            .await
            .map_err(|e| werr("Couldn't prepare the export", &e))?;
            core.emit(Event::WorkspaceExportPreview { id, preview });
            return Ok(());
        }
        WorkspaceCommand::Export { id, options, dest } => {
            let path = dest.clone();
            blocking(core, move |c| {
                let wid = parse_id(&id)?;
                let progress = |done, total| {
                    c.emit(Event::WorkspaceProgress {
                        id: id.clone(),
                        done,
                        total,
                    });
                };
                bundle::export_workspace(&c.workspaces, &wid, &options, &dest, &progress)
            })
            .await
            .map_err(|e| werr("Couldn't export the workspace", &e))?;
            core.emit(Event::Saved {
                what: "Workspace".into(),
                path,
            });
            return Ok(());
        }
        WorkspaceCommand::Import(src) => {
            let report = blocking(core, move |c| {
                import::import_file(&c.workspaces, &src, &c.paths.tmp, aemu_platform::free_space)
            })
            .await
            .map_err(|e| werr("Couldn't import the workspace", &e))?;
            core.emit(Event::WorkspaceImported(report));
        }
        // A plan that can't be made is the reply too (with its number).
        WorkspaceCommand::Plan { id, target, seq } => {
            let plan = fresh_plan(core, id.clone(), target, REOPEN_PLAN_FAILED)
                .await
                .map(|fresh| fresh.plan);
            core.emit(Event::WorkspacePlan { id, seq, plan });
            return Ok(());
        }
        WorkspaceCommand::Reopen {
            id,
            target,
            choices,
        } => {
            // Every way out says it ended (a panic too, when `end` drops).
            let end = reopen::ReopenEnd::new(core, &id);
            let ticket = ticket.unwrap_or_else(|| core.open_workspaces.reopens.ticket());
            let result =
                reopen::reopen(core, id, target, &choices, REOPEN_BOOT_LIMIT, ticket).await;
            end.finish(result.as_ref().err().cloned());
            result?;
        }
        WorkspaceCommand::Close { device } => {
            // Only the link ends; the window and its proxy stay.
            unlink(core, &device, CancelReason::Unlinked);
        }
    }
    emit_list(core).await;
    Ok(())
}

/// A plan made from the current facts, with what it was made from.
pub(crate) struct FreshPlan {
    pub plan: ReopenPlan,
    pub manifest: WorkspaceManifest,
    pub scripts: WorkspaceScripts,
    pub facts: ReopenFacts,
}

/// The plan for opening workspace `id` on `target` (or its recorded
/// device), from the facts as they are now (read on a blocking thread).
/// A failure is reported under `title`.
pub(crate) async fn fresh_plan(
    core: &SharedCore,
    id: String,
    target: Option<String>,
    title: &str,
) -> Result<FreshPlan, UserError> {
    let identities = crate::certs::store(core, |s| Ok(s.list().to_vec()))
        .await
        .map_err(|e| {
            uerr(
                title,
                "The certificate identities couldn't be read; check them under \
                 Certificates, then try again.",
                e.to_string(),
            )
        })?;
    let settings = core.settings();
    let shared = core.clone();
    blocking(core, move |c| {
        let wid = parse_id(&id)?;
        let manifest = c.workspaces.load(&wid)?;
        let scripts = c.workspaces.scripts(&wid)?;
        let kept = plan::kept_pem_sha256(&c.workspaces, &wid);
        let facts = plan::gather_facts(c, &settings, identities, kept, |d| {
            crate::proxy::is_on(&shared, d)
        });
        let plan = plan::build_plan(&manifest, &scripts, &facts, target.as_deref());
        Ok(FreshPlan {
            plan,
            manifest,
            scripts,
            facts,
        })
    })
    .await
    .map_err(|e| werr(title, &e))
}

/// Shows traffic part `part` of workspace `id` as the session (answered
/// as Open session is, with `Event::SessionLoaded`).
pub(crate) async fn show_traffic(
    core: &SharedCore,
    id: &WorkspaceId,
    part: &str,
) -> Result<(), UserError> {
    let (file, report, traces) = parts::open_traffic(core, id, part).await?;
    core.emit(Event::SessionLoaded {
        file,
        flows: report.flows,
        skipped: report.skipped + traces.left_out,
        traces: traces.traces,
        trace_lines_skipped: report.trace_lines_skipped + traces.lines_skipped,
    });
    Ok(())
}

/// Ends the link of the workspace open on `device`, if any, and says so
/// (`Event::WorkspaceClosed`). Whether there was one. `why` says whether
/// the window stays (a workspace Close) or the device went.
fn unlink(core: &SharedCore, device: &str, why: CancelReason) -> bool {
    // A reopen still running on the device does nothing more.
    core.open_workspaces.reopens.cancel(device, why);
    let closed = core.open_workspaces.close(device).is_some();
    if closed {
        core.emit(Event::WorkspaceClosed {
            device: device.to_owned(),
        });
    }
    closed
}

/// Quit: every reopen stops, and none starts any more.
pub(crate) fn quit(core: &Core) {
    core.open_workspaces.reopens.quit();
}

/// The device's window closed or the device was deleted: the link of the
/// workspace open on it ends (the workspace stays), and the list follows.
pub(crate) fn device_closed(core: &SharedCore, device: &str) {
    if unlink(core, device, CancelReason::DeviceGone) {
        let c = core.clone();
        tokio::spawn(async move { emit_list(&c).await });
    }
}

/// Sends `Event::Workspaces` (read on a blocking thread).
pub(crate) async fn emit_list(core: &SharedCore) {
    match blocking(core, |c| Ok(summaries(c))).await {
        Ok(list) => core.emit(Event::Workspaces(list)),
        Err(e) => core.error(werr("Couldn't list the workspaces", &e)),
    }
}

/// The library's view of every listed workspace.
fn summaries(core: &Core) -> Vec<WorkspaceSummary> {
    let present: HashSet<String> = aemu_avd::list_avds(&core.paths.avd_home)
        .into_iter()
        .map(|a| a.id)
        .collect();
    core.workspaces
        .list()
        .into_iter()
        .map(|stored| summary(&core.workspaces, &core.open_workspaces, &present, stored))
        .collect()
}

fn summary(
    store: &WorkspaceStore,
    open: &OpenWorkspaces,
    present: &HashSet<String>,
    stored: StoredWorkspace,
) -> WorkspaceSummary {
    let id = stored.id().clone();
    let bytes = store.size_of(&id);
    let open_on = open.device_of(&id);
    match stored {
        StoredWorkspace::Ready(m) => WorkspaceSummary {
            id: id.to_string(),
            device_present: m
                .device
                .as_ref()
                .is_some_and(|d| present.contains(&d.avd_id)),
            name: m.name,
            device: m.device,
            open_on,
            traffic_parts: m.traffic.len(),
            captures: m.captures.len(),
            bytes,
            updated: Some(m.updated),
            imported: matches!(m.origin, WorkspaceOrigin::Imported { .. }),
            damaged: false,
        },
        StoredWorkspace::Damaged { .. } => WorkspaceSummary {
            id: id.to_string(),
            name: String::new(),
            device: None,
            device_present: false,
            open_on,
            traffic_parts: 0,
            captures: 0,
            bytes,
            updated: None,
            imported: false,
            damaged: true,
        },
    }
}
