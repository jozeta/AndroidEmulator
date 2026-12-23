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
use crate::assessment::{ReportInput, SuppressKey};
use crate::lab::{
    FLAG_CHECK_FAILED, HINT_FAILED, LAB_LOAD_FAILED, LAB_NOTES_FAILED, LabUpdate, PACK_SAVE_FAILED,
    PackDraft, WRITE_UP_FAILED,
};
use crate::state::{Core, SharedCore, uerr};

pub use bundle::{AnnotationApp, ExportOptions, ExportPreview, MAX_BUNDLE_ANNOTATIONS};
pub use import::{ImportReport, MAX_CAPTURE_BYTES, MAX_IMPORT_ENTRIES};
pub use model::*;
pub(crate) use parts::{CAPTURES_DIR, TRAFFIC_DIR, flows_changed};
pub use parts::{SaveReport, UnsavedCounts};
pub use plan::{
    AvdFacts, CaVariants, DeviceMatch, IDENTITY_INSTALLS_CA, PROXY_INSTALLS_CA, ReopenDetails,
    ReopenFacts, ReopenPlan, ReopenStep, StepKind, build_plan, install_step_for, proxy_step_for,
};
pub(crate) use reopen::CancelReason;
pub use reopen::{REOPEN_BOOT_LIMIT, REOPEN_FAILED, REOPEN_PLAN_FAILED, StepState};
pub use store::*;

/// The title of an export that failed (`Event::Error`).
pub const EXPORT_FAILED: &str = "Couldn't export the workspace";
/// What `Event::Saved` names for an assessment report.
pub const REPORT_SAVED: &str = "Assessment report";
/// The title of an assessment report that couldn't be saved.
pub const REPORT_FAILED: &str = "Couldn't save the assessment report";
/// The title of an export preview that couldn't be made.
pub const EXPORT_PREVIEW_FAILED: &str = "Couldn't prepare the export";
/// The title of an import that failed.
pub const IMPORT_FAILED: &str = "Couldn't import the workspace";
/// The title when replacing workbench notes from a bundle failed.
pub const REPLACE_NOTES_FAILED: &str = "Couldn't replace the workbench notes";
/// An import refused because the file's workspace details look secret.
pub const IMPORT_LOOKS_SECRET: &str =
    "This file's workspace details look like they hold a secret, so it wasn't imported.";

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
    /// Parts taken off its list at this start because their file was
    /// missing.
    pub missing_parts: usize,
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
    /// on, and the current proxy, rules and Intercept settings. With
    /// `open` (made from a device's own menu), it is then opened on that
    /// device straight away, with no reopen steps (it records the device
    /// as it is): only while the device's window is open and no other
    /// workspace is open there; otherwise it is only made, and
    /// `Event::WorkspaceNotice` says why.
    Create {
        name: String,
        device: Option<String>,
        snapshot: Option<String>,
        open: bool,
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
    /// `Event::WorkspaceProgress`, then `Event::Saved` or
    /// `Event::WorkspaceExportFailed`, each with `seq`: the dialog's number
    /// for this export).
    Export {
        id: String,
        seq: u64,
        options: ExportOptions,
        dest: PathBuf,
    },
    /// Import the file `src` as a new workspace, by its extension: a
    /// bundle (`.aemuworkspace`) or a traffic recording (`.aemutraffic`)
    /// (answered with `Event::WorkspaceImported`, then `Event::Workspaces`).
    Import(PathBuf),
    /// Replace this computer's workbench notes of the APKs `shas` with the
    /// bundle `src`'s (the user's answer to an import that kept them, M7
    /// D13.1), answered with `Event::WorkspaceNotice`.
    ReplaceAnnotations {
        src: PathBuf,
        shas: Vec<String>,
    },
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
    /// What the Workspace tab shows of workspace `id`: its manifest,
    /// scripts and notes (answered with `Event::WorkspaceDetails`).
    Details(String),
    /// Record the current Match & Replace rules and Intercept settings,
    /// and a Frida plan from device `device`'s runs in this app run (at
    /// most `MAX_FRIDA_PLAN` apps, the most recent), as workspace `id`'s
    /// scripts. Nothing is switched on.
    UpdateScripts {
        id: String,
        device: String,
    },
    /// Record "Not an issue" for `key` in workspace `id` with the user's
    /// `reason` (1 to 500 characters), or change its reason (M7 F10;
    /// answered with `Event::Suppressions`).
    Suppress {
        id: String,
        key: SuppressKey,
        reason: String,
    },
    /// Remove the suppression of `key` (answered with
    /// `Event::Suppressions`).
    Unsuppress {
        id: String,
        key: SuppressKey,
    },
    /// Write the assessment report of workspace `id` (M7 F10 D10.3), made
    /// from `input` as its preview showed it, to `dest` (a path the user
    /// chose; a file there is replaced whole, a link there replaced, never
    /// followed). `include` holds the numbers of the secret-looking pieces
    /// the user ticked (`ReportPreview::secret_looking`); every other one
    /// is left out. Refused while workspace `id` can't be read. Answered
    /// with `Event::Saved` ([`REPORT_SAVED`]) or `Event::Error`
    /// ([`REPORT_FAILED`]).
    Report {
        id: String,
        dest: PathBuf,
        include: Vec<usize>,
        input: Box<ReportInput>,
    },
    /// Load the lab pack file `path` (`.aemulab`, a plain file of at most
    /// 1 MiB) into workspace `id` as its `lab.json` (M7 F18 D18.3).
    /// Answered with `Event::Lab`: `Loaded` or `Failed`.
    LoadLab {
        id: String,
        path: PathBuf,
    },
    /// Check a typed flag for `challenge` (D18.2): hashed, compared in
    /// constant time and dropped; only the attempt is saved. Answered with
    /// `Flag`, then `Loaded`; or `Failed`.
    SubmitFlag {
        id: String,
        challenge: String,
        flag: crate::SecretText,
    },
    /// Reveal `challenge`'s next hint, in order (after the app's confirm).
    /// Answered with `Hint`, then `Loaded`; or `Failed`.
    RevealHint {
        id: String,
        challenge: String,
    },
    /// Save the user's notes on `challenge` (cut at 64 KiB). Answered with
    /// `Loaded` or `Failed`.
    SetLabNotes {
        id: String,
        challenge: String,
        text: String,
    },
    /// Write the lab's write-up (D18.5) to `dest` (a file there is
    /// replaced whole, a link there replaced, never followed). `include`
    /// holds the numbers of the secret-looking pieces the user ticked
    /// (`write_up_preview`); every other one is left out. `view` is the
    /// lab the preview was made from: the file is rendered from it, never
    /// from the lab stored now, so the ticked numbers name the pieces the
    /// user saw (the workspace and its lab must still be there). Answered
    /// with `Saved` or `Failed`.
    WriteUp {
        id: String,
        dest: PathBuf,
        include: Vec<usize>,
        view: Box<crate::lab::LabView>,
    },
    /// The author tool's Save (D18.4): the flags hashed with a fresh salt
    /// and wiped, the pack written owner-only to `dest`. Answered with
    /// `Event::Lab` with an empty id: `Saved` or `Failed`.
    SavePack {
        draft: Box<PackDraft>,
        dest: PathBuf,
    },
}

/// What the Workspace tab shows of one workspace
/// (`Event::WorkspaceDetails`). Imported text in it is untrusted: plain
/// text only.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkspaceDetails {
    pub manifest: WorkspaceManifest,
    pub scripts: WorkspaceScripts,
    pub notes: NotesText,
    /// The workspace's folder.
    pub folder: PathBuf,
}

impl WorkspaceDetails {
    /// Where capture part `part` is (its name is checked when the manifest
    /// is read: `c-` and `[a-z0-9-]`, never a path).
    pub fn capture_path(&self, part: &CapturePart) -> PathBuf {
        self.folder
            .join(parts::CAPTURES_DIR)
            .join(format!("{}.{}", part.name, parts::CAPTURE_EXT))
    }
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
                open,
            } => f
                .debug_struct("Create")
                .field("name", &len(name))
                .field("device", &device.as_deref().map(len))
                .field("snapshot", &snapshot.as_deref().map(len))
                .field("open", open)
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
            WorkspaceCommand::Export {
                id,
                seq,
                options,
                dest,
            } => f
                .debug_struct("Export")
                .field("id", &len(id))
                .field("seq", seq)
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
            WorkspaceCommand::ReplaceAnnotations { src, shas } => f
                .debug_struct("ReplaceAnnotations")
                .field("src", &format!("<{} bytes>", src.as_os_str().len()))
                .field("shas", &shas.len())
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
            WorkspaceCommand::Details(id) => f.debug_tuple("Details").field(&len(id)).finish(),
            WorkspaceCommand::UpdateScripts { id, device } => f
                .debug_struct("UpdateScripts")
                .field("id", &len(id))
                .field("device", &len(device))
                .finish(),
            WorkspaceCommand::Suppress { id, key, reason } => f
                .debug_struct("Suppress")
                .field("id", &len(id))
                .field("key", key)
                .field("reason", &len(reason))
                .finish(),
            WorkspaceCommand::Unsuppress { id, key } => f
                .debug_struct("Unsuppress")
                .field("id", &len(id))
                .field("key", key)
                .finish(),
            WorkspaceCommand::Report {
                id,
                dest,
                include,
                input,
            } => f
                .debug_struct("Report")
                .field("id", &len(id))
                .field("dest", &format!("<{} bytes>", dest.as_os_str().len()))
                .field("include", &include.len())
                .field("input", input)
                .finish(),
            WorkspaceCommand::LoadLab { id, path } => f
                .debug_struct("LoadLab")
                .field("id", &len(id))
                .field("path", &format!("<{} bytes>", path.as_os_str().len()))
                .finish(),
            WorkspaceCommand::SubmitFlag {
                id,
                challenge,
                flag,
            } => f
                .debug_struct("SubmitFlag")
                .field("id", &len(id))
                .field("challenge", &len(challenge))
                .field("flag", &format!("<{} bytes>", flag.expose().len()))
                .finish(),
            WorkspaceCommand::RevealHint { id, challenge } => f
                .debug_struct("RevealHint")
                .field("id", &len(id))
                .field("challenge", &len(challenge))
                .finish(),
            WorkspaceCommand::SetLabNotes {
                id,
                challenge,
                text,
            } => f
                .debug_struct("SetLabNotes")
                .field("id", &len(id))
                .field("challenge", &len(challenge))
                .field("text", &len(text))
                .finish(),
            WorkspaceCommand::WriteUp {
                id,
                dest,
                include,
                view,
            } => f
                .debug_struct("WriteUp")
                .field("id", &len(id))
                .field("dest", &format!("<{} bytes>", dest.as_os_str().len()))
                .field("include", &include.len())
                .field("view", view)
                .finish(),
            WorkspaceCommand::SavePack { draft, dest } => f
                .debug_struct("SavePack")
                .field("draft", draft)
                .field("dest", &format!("<{} bytes>", dest.as_os_str().len()))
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
    // A Save's failure names its device (the close and quit prompts wait
    // for it).
    let saving = match &cmd {
        WorkspaceCommand::Save { device } => Some(device.clone()),
        _ => None,
    };
    let c = core.clone();
    tokio::spawn(async move {
        if let Err(e) = run_ticketed(&c, cmd, ticket).await
            && !is_reopen
        {
            match saving {
                Some(device) => c.emit(Event::WorkspaceSaveFailed { device, error: e }),
                None => c.error(e),
            }
        }
    });
}

/// A user-facing error for a refused workspace action.
fn werr(title: &str, e: &WorkspaceError) -> UserError {
    uerr(title, e.to_string(), "")
}

/// Hint for an export refused because the workspace's details or the
/// scripts left in it look like they hold a secret.
/// Said once imported workbench notes replaced this computer's.
pub fn replaced_text(n: usize) -> String {
    match n {
        1 => "Replaced the workbench notes of 1 app with the imported ones.".into(),
        n => format!("Replaced the workbench notes of {n} apps with the imported ones."),
    }
}

pub const EXPORT_LOOKS_SECRET: &str = "Something in this workspace's details or scripts looks \
     like a secret, so it wasn't exported. Rename the workspace or remove the secret from its \
     rules.";

/// A failed export as the user sees it (titled `EXPORT_FAILED`).
pub(crate) fn export_error(e: &WorkspaceError) -> UserError {
    match e {
        WorkspaceError::LooksSecret => uerr(EXPORT_FAILED, EXPORT_LOOKS_SECRET, ""),
        e => werr(EXPORT_FAILED, e),
    }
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
            open,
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
            let on = device.clone().filter(|_| open);
            let made = blocking(core, move |c| {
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
                c.workspaces.create(&name, init)
            })
            .await
            .map_err(|e| werr(title, &e))?;
            if let Some(device) = on {
                open_created(core, &device, &made).await;
            }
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
            .map_err(|e| werr(EXPORT_PREVIEW_FAILED, &e))?;
            core.emit(Event::WorkspaceExportPreview { id, preview });
            return Ok(());
        }
        WorkspaceCommand::Export {
            id,
            seq,
            options,
            dest,
        } => {
            let path = dest.clone();
            let wid = id.clone();
            let result = blocking(core, move |c| {
                let wid = parse_id(&wid)?;
                let progress = |done, total| {
                    c.emit(Event::WorkspaceProgress {
                        id: wid.to_string(),
                        seq,
                        done,
                        total,
                    });
                };
                bundle::export_workspace(&c.workspaces, &wid, &options, &dest, &progress)
            })
            .await;
            // A failure carries the export's number, like its progress.
            match result {
                Ok(_) => core.emit(Event::Saved {
                    what: "Workspace".into(),
                    path,
                }),
                Err(e) => core.emit(Event::WorkspaceExportFailed {
                    id,
                    seq,
                    error: export_error(&e),
                }),
            }
            return Ok(());
        }
        WorkspaceCommand::Import(src) => {
            let report = blocking(core, move |c| {
                import::import_file(&c.workspaces, &src, &c.paths.tmp, aemu_platform::free_space)
            })
            .await
            .map_err(|e| match e {
                // Not the store's "so it was not saved": nothing was.
                WorkspaceError::LooksSecret => uerr(IMPORT_FAILED, IMPORT_LOOKS_SECRET, ""),
                e => werr(IMPORT_FAILED, &e),
            })?;
            core.emit(Event::WorkspaceImported(report));
        }
        WorkspaceCommand::ReplaceAnnotations { src, shas } => {
            let n = blocking(core, move |c| {
                import::replace_annotations(&c.workspaces, &src, &shas)
            })
            .await
            .map_err(|e| werr(REPLACE_NOTES_FAILED, &e))?;
            core.emit(Event::WorkspaceNotice(replaced_text(n)));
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
        WorkspaceCommand::Details(id) => {
            let details = blocking(core, {
                let id = id.clone();
                move |c| {
                    let wid = parse_id(&id)?;
                    Ok(WorkspaceDetails {
                        manifest: c.workspaces.load(&wid)?,
                        scripts: c.workspaces.scripts(&wid)?,
                        notes: NotesText(c.workspaces.notes(&wid)?),
                        folder: c.workspaces.folder(&wid)?,
                    })
                }
            })
            .await
            .map_err(|e| werr("Couldn't read the workspace", &e))?;
            core.emit(Event::WorkspaceDetails {
                id: id.clone(),
                details: Box::new(details),
            });
            // The suppressions too (a damaged file is said, not hidden).
            let list = blocking(core, {
                let id = id.clone();
                move |c| c.workspaces.suppressions(&parse_id(&id)?)
            })
            .await
            .map_err(|e| werr("Couldn't read the workspace's suppressions", &e))?;
            core.emit(Event::Suppressions {
                id: id.clone(),
                list,
            });
            // And its lab, when one is loaded (a damaged file is said).
            let lab = blocking(core, {
                let id = id.clone();
                move |c| c.workspaces.lab(&parse_id(&id)?)
            })
            .await;
            match lab {
                Ok(Some(view)) => lab_event(core, id, LabUpdate::Loaded(view)),
                Ok(None) => {}
                Err(e) => lab_event(core, id, LabUpdate::Failed(werr(LAB_LOAD_FAILED, &e))),
            }
            return Ok(());
        }
        // Loading a lab moves `updated`: the list is sent again.
        WorkspaceCommand::LoadLab { id, path } => {
            run_lab(core, LabCommand::Load { id, path }).await;
        }
        WorkspaceCommand::SubmitFlag {
            id,
            challenge,
            flag,
        } => {
            run_lab(
                core,
                LabCommand::Submit {
                    id,
                    challenge,
                    flag,
                },
            )
            .await;
            return Ok(());
        }
        WorkspaceCommand::RevealHint { id, challenge } => {
            run_lab(core, LabCommand::Hint { id, challenge }).await;
            return Ok(());
        }
        WorkspaceCommand::SetLabNotes {
            id,
            challenge,
            text,
        } => {
            run_lab(
                core,
                LabCommand::Notes {
                    id,
                    challenge,
                    text,
                },
            )
            .await;
            return Ok(());
        }
        WorkspaceCommand::WriteUp {
            id,
            dest,
            include,
            view,
        } => {
            run_lab(
                core,
                LabCommand::WriteUp {
                    id,
                    dest,
                    include,
                    view,
                },
            )
            .await;
            return Ok(());
        }
        WorkspaceCommand::SavePack { draft, dest } => {
            run_lab(core, LabCommand::SavePack { draft, dest }).await;
            return Ok(());
        }
        WorkspaceCommand::Suppress { id, key, reason } => {
            let list = blocking(core, {
                let id = id.clone();
                move |c| c.workspaces.suppress(&parse_id(&id)?, key, &reason)
            })
            .await
            .map_err(|e| werr("Couldn't record this", &e))?;
            core.emit(Event::Suppressions { id, list });
            // Only `updated` changed: the list is refreshed when next sent.
            return Ok(());
        }
        WorkspaceCommand::Unsuppress { id, key } => {
            let list = blocking(core, {
                let id = id.clone();
                move |c| c.workspaces.unsuppress(&parse_id(&id)?, &key)
            })
            .await
            .map_err(|e| werr("Couldn't remove the suppression", &e))?;
            core.emit(Event::Suppressions { id, list });
            return Ok(());
        }
        WorkspaceCommand::Report {
            id,
            dest,
            include,
            input,
        } => {
            let path = dest.clone();
            blocking(core, move |c| {
                // The workspace is still there (it may have been deleted
                // since the preview).
                let wid = parse_id(&id)?;
                c.workspaces.load(&wid)?;
                // Exactly the input the preview showed, its lab (M7 D10.3)
                // included: nothing is added, so the ticked numbers hold.
                let md = crate::assessment::assessment_report(&input, &include);
                crate::proxy::write_replacing(&dest, |out| {
                    std::io::Write::write_all(out, md.as_bytes()).map_err(|e| e.to_string())
                })
                .map_err(WorkspaceError::Io)
            })
            .await
            .map_err(|e| werr(REPORT_FAILED, &e))?;
            core.emit(Event::Saved {
                what: REPORT_SAVED.into(),
                path,
            });
            return Ok(());
        }
        WorkspaceCommand::UpdateScripts { id, device } => {
            let settings = core.settings();
            let scripts = WorkspaceScripts {
                rules: settings.match_replace.rules.clone(),
                intercept: settings.intercept.clone(),
                frida: frida_plan(&core.frida.session_runs(&device)),
            };
            blocking(core, move |c| {
                c.workspaces.set_scripts(&parse_id(&id)?, &scripts)
            })
            .await
            .map_err(|e| werr("Couldn't update the scripts", &e))?;
        }
    }
    emit_list(core).await;
    Ok(())
}

fn lab_event(core: &SharedCore, id: String, update: LabUpdate) {
    core.emit(Event::Lab { id, update });
}

/// The lab's workspace commands, as `run_lab` takes them.
enum LabCommand {
    Load {
        id: String,
        path: PathBuf,
    },
    Submit {
        id: String,
        challenge: String,
        flag: crate::SecretText,
    },
    Hint {
        id: String,
        challenge: String,
    },
    Notes {
        id: String,
        challenge: String,
        text: String,
    },
    WriteUp {
        id: String,
        dest: PathBuf,
        include: Vec<usize>,
        view: Box<crate::lab::LabView>,
    },
    SavePack {
        draft: Box<PackDraft>,
        dest: PathBuf,
    },
}

/// Runs a lab command (M7 F18) on a blocking thread; every answer, a
/// failure too, is an `Event::Lab`. The typed flag is dropped (and wiped)
/// with the command.
async fn run_lab(core: &SharedCore, cmd: LabCommand) {
    match cmd {
        LabCommand::Load { id, path } => {
            let r = blocking(core, {
                let id = id.clone();
                move |c| c.workspaces.load_lab(&parse_id(&id)?, &path)
            })
            .await;
            let update = match r {
                Ok(view) => LabUpdate::Loaded(view),
                Err(e) => LabUpdate::Failed(werr(LAB_LOAD_FAILED, &e)),
            };
            lab_event(core, id, update);
        }
        LabCommand::Submit {
            id,
            challenge,
            flag,
        } => {
            let r = blocking(core, {
                let id = id.clone();
                move |c| c.workspaces.submit_flag(&parse_id(&id)?, &challenge, &flag)
            })
            .await;
            match r {
                Ok((check, view)) => {
                    lab_event(core, id.clone(), LabUpdate::Flag(check));
                    lab_event(core, id, LabUpdate::Loaded(view));
                }
                Err(e) => lab_event(core, id, LabUpdate::Failed(werr(FLAG_CHECK_FAILED, &e))),
            }
        }
        LabCommand::Hint { id, challenge } => {
            let r = blocking(core, {
                let id = id.clone();
                let challenge = challenge.clone();
                move |c| c.workspaces.reveal_hint(&parse_id(&id)?, &challenge)
            })
            .await;
            match r {
                Ok((index, view)) => {
                    lab_event(core, id.clone(), LabUpdate::Hint { challenge, index });
                    lab_event(core, id, LabUpdate::Loaded(view));
                }
                Err(e) => lab_event(core, id, LabUpdate::Failed(werr(HINT_FAILED, &e))),
            }
        }
        LabCommand::Notes {
            id,
            challenge,
            text,
        } => {
            let r = blocking(core, {
                let id = id.clone();
                move |c| {
                    c.workspaces
                        .set_lab_notes(&parse_id(&id)?, &challenge, &text)
                }
            })
            .await;
            let update = match r {
                Ok((_, view)) => LabUpdate::Loaded(view),
                Err(e) => LabUpdate::Failed(werr(LAB_NOTES_FAILED, &e)),
            };
            lab_event(core, id, update);
        }
        LabCommand::WriteUp {
            id,
            dest,
            include,
            view,
        } => {
            let path = dest.clone();
            let r = blocking(core, {
                let id = id.clone();
                move |c| {
                    // The workspace still has a lab; the file is the
                    // previewed view's, so the ticked numbers hold.
                    c.workspaces.lab(&parse_id(&id)?)?.ok_or_else(|| {
                        WorkspaceError::Refused("Load a lab into this workspace first".into())
                    })?;
                    let md = crate::lab::write_up_with(&view, &include);
                    crate::proxy::write_replacing(&dest, |out| {
                        std::io::Write::write_all(out, md.as_bytes()).map_err(|e| e.to_string())
                    })
                    .map_err(WorkspaceError::Io)
                }
            })
            .await;
            let update = match r {
                Ok(()) => LabUpdate::Saved(path),
                Err(e) => LabUpdate::Failed(werr(WRITE_UP_FAILED, &e)),
            };
            lab_event(core, id, update);
        }
        LabCommand::SavePack { draft, dest } => {
            let path = dest.clone();
            let r = blocking(core, move |_| {
                crate::lab::save_pack(*draft, &dest).map_err(WorkspaceError::from)
            })
            .await;
            let update = match r {
                Ok(_) => LabUpdate::Saved(path),
                Err(e) => LabUpdate::Failed(werr(PACK_SAVE_FAILED, &e)),
            };
            lab_event(core, String::new(), update);
        }
    }
}

/// The Frida plan of a device's runs (oldest first): one entry per app,
/// whether it was unpinned and every preset it was traced with (in
/// `Preset::ALL` order). The [`MAX_FRIDA_PLAN`] apps run most recently, in
/// the order they were first run.
///
/// Decision 9: the plan keeps M5's shape. Of a bypass run only its Unpin
/// is kept (root and screenshot bypasses are not saved), and a script run
/// adds nothing (its "also" parts neither): workspace scripts need their
/// own design, because a shared script runs as root. A run that keeps
/// nothing doesn't count as the app's.
///
/// M7 plan call 5: [`Preset::Jni`](aemu_frida::Preset::Jni) is never
/// written (workspaces don't hold the new presets, and 1.4.0 would refuse
/// the whole `scripts.json` over a preset it doesn't know), so a JNI-only
/// trace keeps nothing.
fn frida_plan(runs: &[(String, crate::RunKind)]) -> Vec<FridaPlanEntry> {
    let saved = |p: &&aemu_frida::Preset| **p != aemu_frida::Preset::Jni;
    let kept = |kind: &crate::RunKind| match kind {
        crate::RunKind::Bypass(_) => kind.unpins(),
        crate::RunKind::Trace(presets) => presets.iter().any(|p| saved(&p)),
        // M7 pre-flight #2: workspaces don't hold the new runs (a Watch or
        // DEX dump's Unpin under "Also" neither), as they don't hold scripts.
        crate::RunKind::Script { .. }
        | crate::RunKind::Watch { .. }
        | crate::RunKind::DexDump { .. }
        | crate::RunKind::Inspect(_) => false,
    };
    let runs: Vec<&(String, crate::RunKind)> = runs.iter().filter(|(_, k)| kept(k)).collect();
    let mut recent: Vec<&str> = Vec::new();
    for (package, _) in runs.iter().rev() {
        if recent.len() == MAX_FRIDA_PLAN {
            break;
        }
        if !recent.contains(&package.as_str()) {
            recent.push(package);
        }
    }
    let mut plan: Vec<FridaPlanEntry> = Vec::new();
    for (package, kind) in runs {
        if !recent.contains(&package.as_str()) {
            continue;
        }
        let i = match plan.iter().position(|e| e.package == *package) {
            Some(i) => i,
            None => {
                plan.push(FridaPlanEntry {
                    package: package.clone(),
                    unpin: false,
                    presets: Vec::new(),
                });
                plan.len() - 1
            }
        };
        let Some(entry) = plan.get_mut(i) else {
            continue;
        };
        match kind {
            crate::RunKind::Bypass(_) => entry.unpin |= kind.unpins(),
            crate::RunKind::Trace(presets) => {
                for p in presets.iter().filter(saved) {
                    if !entry.presets.contains(p) {
                        entry.presets.push(*p);
                    }
                }
            }
            crate::RunKind::Script { .. }
            | crate::RunKind::Watch { .. }
            | crate::RunKind::DexDump { .. }
            | crate::RunKind::Inspect(_) => {}
        }
    }
    for entry in &mut plan {
        entry
            .presets
            .sort_by_key(|p| aemu_frida::Preset::ALL.iter().position(|a| a == p));
    }
    plan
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

/// Opens the workspace `m`, just made from device `device`'s own menu, on
/// that device: no reopen steps, since it records the device as it is.
/// Only while the device's window is open and no other workspace (or
/// reopen) is there; otherwise it stays only made, and a notice says why.
async fn open_created(core: &SharedCore, device: &str, m: &WorkspaceManifest) {
    let name = display(&m.name);
    let has_window = core.live().get(device).is_some_and(|l| l.stream.is_some());
    if !has_window {
        core.emit(Event::WorkspaceNotice(format!(
            "Created {name}. It isn't open on the device because the device's window is \
             closed; open it from its card in the library."
        )));
        return;
    }
    let epoch = core.proxy.live_store().version().0;
    let (id, d) = (m.id.clone(), device.to_owned());
    let opened = blocking(core, move |c| {
        if c.open_workspaces.link(&d).is_some() {
            return Err(WorkspaceError::Busy(String::new()));
        }
        c.open_workspaces.open(&c.workspaces, &d, &id, epoch)
    })
    .await;
    match opened {
        Ok(_) => core.emit(Event::WorkspaceOpened {
            device: device.to_owned(),
            id: m.id.to_string(),
            name: m.name.clone(),
        }),
        Err(_) => core.emit(Event::WorkspaceNotice(format!(
            "Created {name}. It isn't open on the device because another workspace is open \
             there; close that one, then open {name} from its card."
        ))),
    }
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

/// How many flows, traces and captures of `device` its workspace doesn't
/// hold yet, counted now; `None` without a workspace open on it.
pub(crate) fn unsaved_now(core: &SharedCore, device: &str) -> Option<UnsavedCounts> {
    parts::unsaved(core, device)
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
            missing_parts: store.missing_parts(&id),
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
            missing_parts: 0,
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::{BypassPart, MatchMode, Preset, Rule, RuleSide, RuleTarget, RunKind};
    use aemu_platform::{AppPaths, ensure_private_dir};

    const DEV: &str = "research_1";

    fn rule(name: &str) -> Rule {
        Rule {
            name: name.into(),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Literal,
            find: "a".into(),
            replace: "b".into(),
            scope: String::new(),
        }
    }

    fn fx() -> (
        tempfile::TempDir,
        SharedCore,
        WorkspaceId,
        std::sync::mpsc::Receiver<Event>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        ensure_private_dir(&paths.tmp).unwrap();
        let (core, events) = crate::test_core(paths);
        let settings = core.settings();
        let init = new_workspace_from(&settings, &[], None, None, false, None).unwrap();
        let m = core.workspaces.create("Assessment", init).unwrap();
        (dir, core, m.id, events)
    }

    /// M7 T21: Suppress and Unsuppress answer with the list; Details sends
    /// it too; a refused reason is an error and changes nothing.
    #[tokio::test]
    async fn suppress_commands_answer_with_the_list() {
        use crate::assessment::{REASON_EMPTY, SuppressKey};
        let (_dir, core, id, events) = fx();
        let key = SuppressKey::reject("com.a", "h.example", &crate::RejectReason::Unknown);
        let suppressions = |events: &std::sync::mpsc::Receiver<Event>| {
            events
                .try_iter()
                .filter_map(|e| match e {
                    Event::Suppressions { id, list } => Some((id, list)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        run(
            &core,
            WorkspaceCommand::Suppress {
                id: id.to_string(),
                key: key.clone(),
                reason: "lab proxy".into(),
            },
        )
        .await
        .unwrap();
        let got = suppressions(&events);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, id.to_string());
        assert_eq!(got[0].1.len(), 1);
        assert_eq!(got[0].1[0].reason, "lab proxy");
        let err = run(
            &core,
            WorkspaceCommand::Suppress {
                id: id.to_string(),
                key: key.clone(),
                reason: " ".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{err:?}").contains(REASON_EMPTY), "{err:?}");
        assert_eq!(core.workspaces.suppressions(&id).unwrap().len(), 1);
        run(&core, WorkspaceCommand::Details(id.to_string()))
            .await
            .unwrap();
        assert_eq!(suppressions(&events)[0].1.len(), 1);
        run(
            &core,
            WorkspaceCommand::Unsuppress {
                id: id.to_string(),
                key: key.clone(),
            },
        )
        .await
        .unwrap();
        assert!(suppressions(&events)[0].1.is_empty());
        // Debug shows no reason text.
        let cmd = WorkspaceCommand::Suppress {
            id: id.to_string(),
            key,
            reason: "password=hunter2".into(),
        };
        assert!(!format!("{cmd:?}").contains("hunter2"));
    }

    /// M7 T31 (pre-flight #32): the lab commands answer with `Event::Lab`,
    /// failures too; Details sends the lab; the report takes the
    /// workspace's lab when the app sent none.
    #[tokio::test]
    async fn lab_commands_answer_with_lab_events() {
        use crate::lab::{DraftChallenge, FlagCheck, LabUpdate, PackDraft};
        let (dir, core, id, events) = fx();
        let labs = |events: &std::sync::mpsc::Receiver<Event>| {
            events
                .try_iter()
                .filter_map(|e| match e {
                    Event::Lab { id, update } => Some((id, update)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        // The author tool's Save: a pack file, answered with an empty id.
        let pack = dir.path().join("lab.aemulab");
        let draft = PackDraft {
            title: "Lab".into(),
            challenges: vec![DraftChallenge {
                id: "c1".into(),
                title: "First".into(),
                hints: vec!["look".into()],
                ..DraftChallenge::default()
            }],
            flags: vec![zeroize::Zeroizing::new("FLAG{c0ffee-5eed}".into())],
            ..PackDraft::default()
        };
        run(
            &core,
            WorkspaceCommand::SavePack {
                draft: Box::new(draft),
                dest: pack.clone(),
            },
        )
        .await
        .unwrap();
        let got = labs(&events);
        assert!(matches!(&got[..], [(i, LabUpdate::Saved(p))] if i.is_empty() && *p == pack));
        let wid = id.to_string();
        run(
            &core,
            WorkspaceCommand::LoadLab {
                id: wid.clone(),
                path: pack.clone(),
            },
        )
        .await
        .unwrap();
        let got = labs(&events);
        assert!(matches!(&got[..], [(i, LabUpdate::Loaded(_))] if *i == wid));
        run(
            &core,
            WorkspaceCommand::SubmitFlag {
                id: wid.clone(),
                challenge: "c1".into(),
                flag: crate::SecretText::new("FLAG{c0ffee-5eed}".into()),
            },
        )
        .await
        .unwrap();
        let got = labs(&events);
        assert!(matches!(
            &got[..],
            [(_, LabUpdate::Flag(FlagCheck::Correct)), (_, LabUpdate::Loaded(v))] if v.solved() == 1
        ));
        run(
            &core,
            WorkspaceCommand::RevealHint {
                id: wid.clone(),
                challenge: "c1".into(),
            },
        )
        .await
        .unwrap();
        let got = labs(&events);
        assert!(matches!(
            &got[..],
            [(_, LabUpdate::Hint { challenge, index: 0 }), (_, LabUpdate::Loaded(_))] if challenge == "c1"
        ));
        // No second hint: a failure, as a lab event.
        run(
            &core,
            WorkspaceCommand::RevealHint {
                id: wid.clone(),
                challenge: "c1".into(),
            },
        )
        .await
        .unwrap();
        let got = labs(&events);
        assert!(
            matches!(&got[..], [(_, LabUpdate::Failed(e))] if e.title == crate::lab::HINT_FAILED)
        );
        run(
            &core,
            WorkspaceCommand::SetLabNotes {
                id: wid.clone(),
                challenge: "c1".into(),
                text: "in logcat".into(),
            },
        )
        .await
        .unwrap();
        let got = labs(&events);
        assert!(matches!(&got[..], [(_, LabUpdate::Loaded(v))]
            if v.progress.challenges[0].notes == "in logcat"));
        run(&core, WorkspaceCommand::Details(wid.clone()))
            .await
            .unwrap();
        let previewed = match &labs(&events)[..] {
            [(_, LabUpdate::Loaded(v))] => v.clone(),
            other => panic!("the lab: {other:?}"),
        };
        // The stored notes change after the preview (an answer in flight):
        // the write-up is the previewed view's, so a piece the preview never
        // listed can't be written, whatever numbers were ticked.
        let aws = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow (a fake key) nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        run(
            &core,
            WorkspaceCommand::SetLabNotes {
                id: wid.clone(),
                challenge: "c1".into(),
                text: format!("key {aws}"),
            },
        )
        .await
        .unwrap();
        labs(&events);
        let dest = dir.path().join("write-up.md");
        run(
            &core,
            WorkspaceCommand::WriteUp {
                id: wid.clone(),
                dest: dest.clone(),
                include: (0..16).collect(),
                view: Box::new(previewed),
            },
        )
        .await
        .unwrap();
        assert!(matches!(&labs(&events)[..], [(_, LabUpdate::Saved(p))] if *p == dest));
        let md = std::fs::read_to_string(&dest).unwrap();
        assert!(md.contains("in logcat") && md.contains("First"), "{md}");
        assert!(!md.contains(aws), "{md}");
        assert!(!md.contains("c0ffee"));
        // A pack that isn't one: Failed, with the load title.
        let bad = dir.path().join("bad.aemulab");
        std::fs::write(&bad, b"{}").unwrap();
        run(
            &core,
            WorkspaceCommand::LoadLab {
                id: wid.clone(),
                path: bad,
            },
        )
        .await
        .unwrap();
        assert!(matches!(&labs(&events)[..], [(_, LabUpdate::Failed(e))]
            if e.title == crate::lab::LAB_LOAD_FAILED));
        // The report holds exactly the input sent (M7 D10.3): no lab when
        // the app sent none, and the app's lab before the notes.
        let mut input = ReportInput {
            workspace: "Assessment".into(),
            range: None,
            saved: OffsetDateTime::now_utc(),
            devices: vec![],
            apps: vec![],
            analysed: vec![],
            items: vec![],
            suppressions: vec![],
            notes: String::new(),
            app_version: "1.5.0".into(),
            lab: None,
        };
        let report = dir.path().join("report.md");
        let write = |input: &ReportInput| WorkspaceCommand::Report {
            id: wid.clone(),
            dest: report.clone(),
            include: vec![],
            input: Box::new(input.clone()),
        };
        run(&core, write(&input)).await.unwrap();
        let md = std::fs::read_to_string(&report).unwrap();
        assert!(!md.contains("## Lab"), "{md}");
        input.lab = core
            .workspaces
            .lab(&parse_id(&wid).unwrap())
            .unwrap()
            .map(Box::new);
        input.notes = "my notes".into();
        run(&core, write(&input)).await.unwrap();
        let md = std::fs::read_to_string(&report).unwrap();
        let (lab, notes, suppressed) = (
            md.find("## Lab").expect("the lab"),
            md.find("## Notes").unwrap(),
            md.find("## Suppressed").unwrap(),
        );
        assert!(suppressed < lab && lab < notes, "{md}");
        assert!(md.contains("Solved 1 of 1"), "{md}");
    }

    /// M7 T22: Report writes the report of the input shown in the preview,
    /// with only the ticked secret-looking pieces; a gone workspace writes
    /// nothing.
    #[tokio::test]
    async fn report_command_writes_the_previewed_report() {
        use crate::assessment::{ReportInput, ReportItem, report_preview};
        let (dir, core, id, events) = fx();
        let aws = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let now = OffsetDateTime::now_utc();
        let input = ReportInput {
            workspace: "Assessment".into(),
            range: None,
            saved: now,
            devices: vec![DEV.into()],
            apps: vec![],
            analysed: vec![],
            items: vec![ReportItem::finding(
                crate::FindingKind::Cleartext,
                "a.example",
                "/x",
            )],
            suppressions: vec![],
            notes: format!("found {aws}"),
            app_version: "1.5.0".into(),
            lab: None,
        };
        assert_eq!(report_preview(&input).secret_looking.len(), 1);
        let dest = dir.path().join("report.md");
        run(
            &core,
            WorkspaceCommand::Report {
                id: id.to_string(),
                dest: dest.clone(),
                include: vec![],
                input: Box::new(input.clone()),
            },
        )
        .await
        .unwrap();
        let md = std::fs::read_to_string(&dest).unwrap();
        assert!(md.starts_with("# Assessment report"), "{md}");
        assert!(md.contains("`a.example/x`") && !md.contains(aws), "{md}");
        assert!(events.try_iter().any(|e| matches!(
            e,
            Event::Saved { ref what, ref path } if what == REPORT_SAVED && *path == dest
        )));
        // Debug shows no text of the input.
        let cmd = WorkspaceCommand::Report {
            id: id.to_string(),
            dest: dest.clone(),
            include: vec![0],
            input: Box::new(input.clone()),
        };
        assert!(!format!("{cmd:?}").contains(aws));
        // A workspace that is gone: refused, nothing written.
        core.workspaces.delete(&id).unwrap();
        let other = dir.path().join("other.md");
        let err = run(
            &core,
            WorkspaceCommand::Report {
                id: id.to_string(),
                dest: other.clone(),
                include: vec![],
                input: Box::new(input),
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{err:?}").contains(REPORT_FAILED), "{err:?}");
        assert!(!other.exists());
    }

    #[tokio::test]
    async fn update_scripts_takes_rules_intercept_and_runs() {
        let (_dir, core, id, events) = fx();
        {
            let mut s = core.settings.lock().unwrap();
            s.match_replace.rules = vec![rule("one"), rule("two")];
            s.intercept.responses = true;
            s.intercept.pause_when = "host:example.com".into();
        }
        let f = &core.frida;
        f.note_run(
            DEV,
            "com.example.bank",
            RunKind::Bypass(vec![BypassPart::Unpin]),
        );
        f.note_run(
            DEV,
            "com.example.shop",
            RunKind::Trace(vec![Preset::Crypto]),
        );
        f.note_run(
            DEV,
            "com.example.bank",
            RunKind::Trace(vec![Preset::Crypto]),
        );
        f.note_run(
            DEV,
            "com.example.shop",
            RunKind::Bypass(vec![BypassPart::Unpin]),
        );
        // Another device's runs are not this plan's.
        f.note_run(
            "play_1",
            "com.example.other",
            RunKind::Bypass(vec![BypassPart::Unpin]),
        );
        run(
            &core,
            WorkspaceCommand::UpdateScripts {
                id: id.to_string(),
                device: DEV.into(),
            },
        )
        .await
        .unwrap();
        let scripts = core.workspaces.scripts(&id).unwrap();
        assert_eq!(scripts.rules, vec![rule("one"), rule("two")]);
        assert!(scripts.intercept.responses);
        assert_eq!(scripts.intercept.pause_when, "host:example.com");
        assert_eq!(
            scripts.frida,
            vec![
                FridaPlanEntry {
                    package: "com.example.bank".into(),
                    unpin: true,
                    presets: vec![Preset::Crypto],
                },
                FridaPlanEntry {
                    package: "com.example.shop".into(),
                    unpin: true,
                    presets: vec![Preset::Crypto],
                },
            ]
        );
        // The list follows.
        assert!(events.try_iter().any(|e| matches!(e, Event::Workspaces(_))));
    }

    #[test]
    fn frida_plan_keeps_the_most_recent_apps() {
        let runs: Vec<(String, RunKind)> = (0..20)
            .map(|i| {
                (
                    format!("com.example.app{i}"),
                    RunKind::Bypass(vec![BypassPart::Unpin]),
                )
            })
            .collect();
        let plan = frida_plan(&runs);
        assert_eq!(plan.len(), MAX_FRIDA_PLAN);
        assert_eq!(plan[0].package, "com.example.app4");
        assert_eq!(plan[15].package, "com.example.app19");
        let traced = frida_plan(&[
            (
                "a.b".into(),
                RunKind::Trace(vec![Preset::ALL[1], Preset::ALL[0]]),
            ),
            ("a.b".into(), RunKind::Trace(vec![Preset::ALL[0]])),
        ]);
        assert_eq!(traced[0].presets, vec![Preset::ALL[0], Preset::ALL[1]]);
        assert!(!traced[0].unpin);
    }

    #[test]
    fn jni_never_written_to_frida_plan() {
        // Plan call 5: workspaces don't hold the new presets, and 1.4.0
        // would refuse the whole scripts.json over an unknown one.
        let plan = frida_plan(&[(
            "com.a".into(),
            RunKind::Trace(vec![Preset::Crypto, Preset::Jni]),
        )]);
        assert_eq!(plan[0].presets, vec![Preset::Crypto]);
        assert!(frida_plan(&[("com.a".into(), RunKind::Trace(vec![Preset::Jni]))]).is_empty());
        // A JNI-only trace doesn't make the app one of the recent ones.
        let mut runs: Vec<(String, RunKind)> = (0..MAX_FRIDA_PLAN)
            .map(|i| {
                (
                    format!("com.example.app{i}"),
                    RunKind::Trace(vec![Preset::File]),
                )
            })
            .collect();
        runs.push(("com.jni".into(), RunKind::Trace(vec![Preset::Jni])));
        let plan = frida_plan(&runs);
        assert_eq!(plan.len(), MAX_FRIDA_PLAN);
        assert!(plan.iter().all(|e| e.package != "com.jni"));
    }

    #[test]
    fn new_run_kinds_add_nothing_to_frida_plan() {
        // Pre-flight #2: Watch, DEX dump and Inspect runs keep nothing, as
        // a Script run does, even with Unpin under "Also".
        let unpin = vec![BypassPart::Unpin];
        let runs: Vec<(String, RunKind)> = vec![
            (
                "com.a".into(),
                RunKind::Watch {
                    methods: vec!["Lcom/a/B;->c()V".into()],
                    also: unpin.clone(),
                },
            ),
            ("com.b".into(), RunKind::DexDump { also: unpin }),
            ("com.c".into(), RunKind::Inspect(crate::Inspect::Classes)),
            ("com.d".into(), RunKind::Inspect(crate::Inspect::Memory)),
            ("com.e".into(), RunKind::Inspect(crate::Inspect::Keystore)),
        ];
        assert!(frida_plan(&runs).is_empty());
        // Beside a kept run they add nothing to its entry either.
        let mut with = runs.clone();
        with.push(("com.a".into(), RunKind::Trace(vec![Preset::Crypto])));
        assert_eq!(
            frida_plan(&with),
            vec![FridaPlanEntry {
                package: "com.a".into(),
                unpin: false,
                presets: vec![Preset::Crypto],
            }]
        );
    }

    #[test]
    fn workspace_update_keeps_only_unpin_from_bypass_runs() {
        // Decision 9: the plan keeps M5's shape; of a bypass run only its
        // Unpin is kept, and a script run (its "also" parts too) adds
        // nothing, so an app with only those has no entry.
        let plan = frida_plan(&[
            (
                "com.a".into(),
                RunKind::Bypass(vec![BypassPart::Root, BypassPart::Screenshots]),
            ),
            (
                "com.b".into(),
                RunKind::Bypass(vec![BypassPart::Unpin, BypassPart::Root]),
            ),
            (
                "com.c".into(),
                RunKind::Script {
                    name: "probe".into(),
                    also: vec![BypassPart::Unpin],
                },
            ),
            ("com.c".into(), RunKind::Trace(vec![Preset::Crypto])),
        ]);
        assert_eq!(
            plan,
            vec![
                FridaPlanEntry {
                    package: "com.b".into(),
                    unpin: true,
                    presets: vec![],
                },
                FridaPlanEntry {
                    package: "com.c".into(),
                    unpin: false,
                    presets: vec![Preset::Crypto],
                },
            ]
        );
        // The saved form is M5's: no bypass part or script name in it.
        let json = serde_json::to_string(&plan).unwrap();
        assert!(!json.contains("root") && !json.contains("probe"), "{json}");
    }

    #[tokio::test]
    async fn details_send_manifest_scripts_and_notes() {
        let (_dir, core, id, events) = fx();
        core.workspaces.set_notes(&id, "<b>x</b>").unwrap();
        run(&core, WorkspaceCommand::Details(id.to_string()))
            .await
            .unwrap();
        let details = events
            .try_iter()
            .find_map(|e| match e {
                Event::WorkspaceDetails { id: i, details } if i == id.as_str() => Some(details),
                _ => None,
            })
            .expect("details sent");
        assert_eq!(details.manifest.name, "Assessment");
        assert_eq!(details.notes, "<b>x</b>");
        let part = CapturePart {
            name: "c-20261217-100000".into(),
            from: "x".into(),
            size: 1,
            added: time::OffsetDateTime::UNIX_EPOCH,
        };
        assert_eq!(
            details.capture_path(&part),
            core.workspaces
                .dir_of(&id)
                .join("captures")
                .join("c-20261217-100000.pcap")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_save_names_its_device() {
        let (_dir, core, _id, events) = fx();
        handle(&core, WorkspaceCommand::Save { device: DEV.into() });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match events.recv_timeout(std::time::Duration::from_millis(50)) {
                Ok(Event::WorkspaceSaveFailed { device, error }) => {
                    assert_eq!(device, DEV);
                    assert_eq!(error.title, "Couldn't save to the workspace");
                    break;
                }
                Ok(Event::Error(e)) => panic!("not named: {e:?}"),
                _ => assert!(std::time::Instant::now() < deadline, "no answer"),
            }
        }
    }

    /// A finished flow of `DEV` in the live store.
    fn add_flow(core: &SharedCore, path: &str) {
        use aemu_proxy::{FlowState, NewFlow, Origin, Protocol, Transport};
        let live = core.proxy.live_store();
        let id = live.begin(
            NewFlow {
                started: time::OffsetDateTime::now_utc(),
                device: DEV.into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: "example.com".into(),
                path: path.into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: Origin::Device,
            },
            vec![],
        );
        live.respond(id, 200, vec![]);
        live.finish(id, FlowState::Complete);
    }

    #[tokio::test]
    async fn unsaved_now_counts_without_the_throttle() {
        let (_dir, core, id, events) = fx();
        assert_eq!(unsaved_now(&core, DEV), None, "no workspace open");
        let epoch = core.proxy.live_store().version().0;
        core.open_workspaces
            .open(&core.workspaces, DEV, &id, epoch)
            .unwrap();
        assert_eq!(unsaved_now(&core, DEV), Some(UnsavedCounts::default()));
        let sent = || -> Vec<usize> {
            events
                .try_iter()
                .filter_map(|e| match e {
                    Event::WorkspaceUnsaved { device, counts } if device == DEV => {
                        Some(counts.flows)
                    }
                    _ => None,
                })
                .collect()
        };
        // The first change is sent at once; the next one waits a second.
        add_flow(&core, "/a");
        parts::flows_changed(&core);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(sent(), [1]);
        add_flow(&core, "/b");
        parts::flows_changed(&core);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(
            sent(),
            [0usize; 0],
            "throttled: the last event still says 1"
        );
        // The probe counts now, past the throttle.
        assert_eq!(unsaved_now(&core, DEV).map(|c| c.flows), Some(2));
        let probe = crate::UnsavedProbe(std::sync::Arc::downgrade(&core));
        assert_eq!(probe.counts(DEV).map(|c| c.flows), Some(2));
    }
}
