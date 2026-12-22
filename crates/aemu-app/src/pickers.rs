//! Native file pickers (rfd). A picker blocks until the user chooses, so it
//! runs in the device window's callback after the window's lock is released.

use aemu_core::{
    Command, DownloadDest, DownloadItem, FlowId, HarCredentials, ProxyCommand, ToolCommand,
    WorkspaceCommand,
};
use std::path::{Path, PathBuf};

/// Said by the Save session control when the chosen file exists: a session
/// is always a new file.
pub const SESSION_EXISTS: &str =
    "A file with that name already exists, and a session never replaces one. Choose a new name.";

/// Said by the export dialog when the chosen file exists: an export is
/// always a new file.
pub const EXPORT_EXISTS: &str =
    "A file with that name already exists, and an export never replaces one. Choose a new name.";

/// A file picker a device window asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// APKs to install.
    Apks,
    /// One APK file to analyze (no device is used).
    AnalyzeApk,
    /// Files to upload to the device folder `remote_dir` (Upload…).
    Push { remote_dir: String },
    /// Where device items go on this computer: a file picker for one file
    /// (`single`), a folder picker otherwise (plan decision 13).
    Download {
        items: Vec<DownloadItem>,
        single: bool,
    },
    /// Where to write a HAR file of the flows `ids`, checked in the store
    /// at `epoch`.
    SaveHar {
        ids: Vec<FlowId>,
        credentials: HarCredentials,
        epoch: u64,
    },
    /// Where to save the traffic shown (the store at `epoch`) as a session
    /// file; `traces_of`: with the Frida traces of this device (or of the
    /// open session; see `ProxyCommand::SaveSession`).
    SaveSession {
        epoch: u64,
        traces_of: Option<String>,
    },
    /// A session file to open.
    OpenSession,
    /// Where to save the findings report of the store at `epoch` (the
    /// findings' epoch), for `device`'s flows or every device's; with the
    /// Flows filter on, its text and the flows that pass it.
    SaveFindings {
        epoch: u64,
        device: Option<String>,
        filter: Option<(String, Vec<FlowId>)>,
    },
    /// Where to save the endpoint map of the store at `epoch`, for
    /// `device`'s flows or every device's (and the filter, as above),
    /// grouped as the Map view shows it.
    SaveEndpoints {
        epoch: u64,
        device: Option<String>,
        grouping: aemu_core::MapGrouping,
        filter: Option<(String, Vec<FlowId>)>,
    },
    /// A payload file for Repeater tab `tab`'s Intruder. Only the path goes
    /// back to the tab; the core reads and checks the file (size, regular
    /// file) when a run starts.
    PayloadFile { tab: u64 },
    /// A traffic recording to add to workspace `id` (its Workspace tab's
    /// "Add traffic file…").
    WorkspaceTrafficFile { id: String },
    /// Where Export database… publishes the snapshot `local` (in its copy
    /// folder) of the device database named `name`.
    ExportDatabase { local: PathBuf, name: String },
    /// Where "Save cell to file…" writes the selected cell (the Database
    /// view's worker writes it; never over an existing file).
    DbCellSave { name: String },
    /// The file the cell editor's "From file…" reads (up to 64 MiB).
    DbCellOpen,
    /// A script file for the Frida tab's Scripts ("Open a script file…"):
    /// the core copies it into the script store, never runs it from there.
    /// `request` is the Scripts pane's number for the store's answer, which
    /// opens the new script.
    OpenScriptFile { request: u64 },
    /// Where "Save as text…" writes Frida run `run`'s output (the lines
    /// that pass `filter`). The OS dialog asks before replacing a file; the
    /// core adds `.txt` to a name the host would act on by itself.
    SaveFridaOutput {
        run: aemu_core::RunId,
        filter: aemu_core::OutputFilter,
    },
    /// Where the Workspace tab's assessment report of workspace `id` goes:
    /// the report of `input` as its preview showed it, with the ticked
    /// secret-looking pieces `include` (M7 F10).
    SaveAssessmentReport {
        id: String,
        include: Vec<usize>,
        input: Box<aemu_core::ReportInput>,
    },
    /// A GPX or KML route for the Device tab's Location group ("Open
    /// route…"). The app reads it at once (`open_route`: capped, a plain
    /// file only) and hands the tracks to the tab; nothing is sent.
    OpenRoute,
    /// "Load lab…": a `.aemulab` pack for workspace `id` (M7 F18); the core
    /// checks it (a plain file of at most 1 MiB, no plain flag).
    OpenLabPack { id: String },
    /// Where workspace `id`'s write-up goes, with the ticked secret-looking
    /// pieces `include` (M7 D18.5).
    /// `view` is the lab the preview was made from: the core writes it.
    SaveWriteUp {
        id: String,
        include: Vec<usize>,
        view: Box<aemu_core::LabView>,
    },
    /// Where the author tool's pack goes (M7 D18.4): the core hashes the
    /// flags with a fresh salt and wipes them.
    SaveLabPack { draft: crate::panels::lab::DraftBox },
}

impl Pick {
    /// A picker of the Traffic tab (it hears how it ended).
    pub fn is_traffic(&self) -> bool {
        matches!(
            self,
            Pick::SaveHar { .. }
                | Pick::SaveSession { .. }
                | Pick::OpenSession
                | Pick::SaveFindings { .. }
                | Pick::SaveEndpoints { .. }
        )
    }
}

/// Shows the picker; returns the chosen files (none if cancelled). Not
/// unit-tested: it opens a native dialog.
pub fn run_pick(pick: &Pick) -> Vec<PathBuf> {
    let dialog = rfd::FileDialog::new();
    let chosen = match pick {
        Pick::Apks => dialog
            .set_title("Install APK")
            .add_filter("Android app (APK)", &["apk"])
            .pick_files(),
        Pick::AnalyzeApk => dialog
            .set_title("Analyze an APK file")
            .add_filter("Android app (APK)", &["apk"])
            .pick_file()
            .map(|p| vec![p]),
        Pick::Push { .. } => dialog.set_title("Upload to device").pick_files(),
        Pick::Download {
            items,
            single: true,
        } => dialog
            .set_title("Download")
            .set_file_name(download_name(items))
            .save_file()
            .map(|p| vec![p]),
        Pick::Download { .. } => dialog
            .set_title("Download to a folder")
            .pick_folder()
            .map(|p| vec![p]),
        Pick::SaveHar { .. } => dialog
            .set_title("Export HAR")
            .add_filter("HAR file", &["har"])
            .set_file_name("traffic.har")
            .save_file()
            .map(|p| vec![p]),
        Pick::SaveSession { .. } => dialog
            .set_title("Save traffic session")
            .add_filter("Traffic session", &["aemutraffic"])
            .set_file_name("traffic.aemutraffic")
            .save_file()
            .map(|p| vec![p]),
        Pick::OpenSession => dialog
            .set_title("Open traffic session")
            .add_filter("Traffic session", &["aemutraffic"])
            .pick_file()
            .map(|p| vec![p]),
        Pick::SaveFindings { .. } => dialog
            .set_title("Save findings report")
            .add_filter("Markdown", &["md"])
            .set_file_name("findings.md")
            .save_file()
            .map(|p| vec![p]),
        Pick::SaveEndpoints { .. } => dialog
            .set_title("Save endpoint map")
            .add_filter("Markdown", &["md"])
            .set_file_name("endpoints.md")
            .save_file()
            .map(|p| vec![p]),
        Pick::PayloadFile { .. } => dialog
            .set_title("Load payload file")
            .pick_file()
            .map(|p| vec![p]),
        Pick::WorkspaceTrafficFile { .. } => dialog
            .set_title("Add traffic file")
            .add_filter("Traffic recording", &["aemutraffic"])
            .pick_file()
            .map(|p| vec![p]),
        Pick::ExportDatabase { name, .. } => dialog
            .set_title("Export database")
            .set_file_name(safe_name(name, "database.db"))
            .save_file()
            .map(|p| vec![p]),
        Pick::DbCellSave { name } => dialog
            .set_title("Save cell to file")
            .set_file_name(safe_name(name, "cell.bin"))
            .save_file()
            .map(|p| vec![p]),
        Pick::DbCellOpen => dialog
            .set_title("Set the cell from a file")
            .pick_file()
            .map(|p| vec![p]),
        Pick::OpenScriptFile { .. } => dialog
            .set_title("Open a script file")
            .add_filter("JavaScript", &["js"])
            .pick_file()
            .map(|p| vec![p]),
        Pick::OpenRoute => dialog
            .set_title("Open route")
            .add_filter("Route (GPX or KML)", &["gpx", "kml", "kmz"])
            .pick_file()
            .map(|p| vec![p]),
        Pick::SaveAssessmentReport { .. } => dialog
            .set_title("Save assessment report")
            .add_filter("Markdown", &["md"])
            .set_file_name("assessment-report.md")
            .save_file()
            .map(|p| vec![p]),
        Pick::OpenLabPack { .. } => dialog
            .set_title("Load lab")
            .add_filter("Lab pack", &[aemu_core::LAB_EXT])
            .pick_file()
            .map(|p| vec![p]),
        Pick::SaveWriteUp { .. } => dialog
            .set_title("Save write-up")
            .add_filter("Markdown", &["md"])
            .set_file_name("write-up.md")
            .save_file()
            .map(|p| vec![p]),
        Pick::SaveLabPack { .. } => dialog
            .set_title("Save lab pack")
            .add_filter("Lab pack", &[aemu_core::LAB_EXT])
            .set_file_name("lab.aemulab")
            .save_file()
            .map(|p| vec![p]),
        Pick::SaveFridaOutput { .. } => dialog
            .set_title("Save output as text")
            .add_filter("Text", &["txt"])
            .set_file_name("frida-output.txt")
            .save_file()
            .map(|p| vec![p]),
    };
    chosen.unwrap_or_default()
}

/// The kinds of file Import… takes: a workspace bundle or a traffic
/// recording.
pub const WORKSPACE_IMPORT_EXTS: [&str; 2] = [aemu_core::BUNDLE_EXT, "aemutraffic"];

/// Asks for a file to import as a workspace (none if cancelled). Not
/// unit-tested: it opens a native dialog.
pub fn pick_workspace_import() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Import workspace")
        .add_filter("Workspace or traffic recording", &WORKSPACE_IMPORT_EXTS)
        .add_filter("Workspace", &[aemu_core::BUNDLE_EXT])
        .add_filter("Traffic recording", &["aemutraffic"])
        .pick_file()
}

/// Asks for an APK file to open in the workbench (none if cancelled). The
/// core copies it; it is never read in place. Not unit-tested: it opens a
/// native dialog.
pub fn pick_workbench_apk() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Open an APK in the workbench")
        .add_filter("Android app (APK)", &["apk"])
        .pick_file()
}

/// Asks for a ProGuard or R8 `mapping.txt` to read into a workbench's
/// renames (none if cancelled). The core reads it with its caps. Not
/// unit-tested: it opens a native dialog.
pub fn pick_mapping() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Import a mapping file")
        .add_filter("ProGuard or R8 mapping", &["txt"])
        .pick_file()
}

/// Asks where "Save a copy…" puts a patched APK, suggesting `name` (none
/// if cancelled). Not unit-tested: it opens a native dialog.
pub fn pick_patched_copy(name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Save a copy of the patched APK")
        .add_filter("Android app (APK)", &["apk"])
        .set_file_name(name)
        .save_file()
}

/// Asks where to save the local signing certificate (none if cancelled).
/// Not unit-tested: it opens a native dialog.
pub fn pick_signing_certificate() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Export signing certificate")
        .add_filter("Certificate (DER)", &["der", "cer"])
        .set_file_name("androidemulator-signing.der")
        .save_file()
}

/// Asks for the new folder a sweep's contact sheet is saved into,
/// suggesting `name` (none if cancelled). The folder is made new; an
/// existing one is never written into. Not unit-tested: it opens a native
/// dialog.
pub fn pick_sweep_sheet(name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Save sweep sheet as a new folder")
        .set_file_name(name)
        .save_file()
}

/// Asks where to export a workspace, suggesting `file_name` (none if
/// cancelled). Not unit-tested: it opens a native dialog.
pub fn pick_workspace_export(file_name: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title("Export workspace")
        .add_filter("Workspace", &[aemu_core::BUNDLE_EXT])
        .set_file_name(file_name)
        .save_file()
}

/// The file an export chosen as `path` writes: with the bundle extension
/// added when the dialog left it out, and refused when something is there
/// already (the save dialog may have offered to replace it).
pub fn export_dest(path: PathBuf) -> Result<PathBuf, &'static str> {
    let has_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(aemu_core::BUNDLE_EXT));
    let dest = match has_ext {
        true => path,
        false => {
            let mut name = path.file_name().unwrap_or_default().to_os_string();
            name.push(".");
            name.push(aemu_core::BUNDLE_EXT);
            path.with_file_name(name)
        }
    };
    match exists(&dest) {
        true => Err(EXPORT_EXISTS),
        false => Ok(dest),
    }
}

/// The import of the file `path`, if it is one Import… takes (the dialog's
/// filter is advisory on some platforms).
pub fn import_command(path: PathBuf) -> Option<Command> {
    let ext = path.extension()?.to_str()?;
    WORKSPACE_IMPORT_EXTS
        .iter()
        .any(|e| e.eq_ignore_ascii_case(ext))
        .then(|| Command::Workspace(WorkspaceCommand::Import(path)))
}

/// Why the files chosen in `pick` are refused before anything is sent: a
/// session is never saved over an existing file (the save dialog may have
/// offered to replace it).
pub fn refusal(pick: &Pick, paths: &[PathBuf]) -> Option<&'static str> {
    match (pick, paths.first()) {
        (Pick::SaveSession { .. }, Some(p)) if exists(p) => Some(SESSION_EXISTS),
        _ => None,
    }
}

/// Whether anything (also a broken link) is at `p`.
fn exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

/// The commands for the files chosen in `pick` on device `id`.
pub fn commands_for(id: &str, pick: &Pick, paths: Vec<PathBuf>) -> Vec<Command> {
    match pick {
        Pick::Apks => paths
            .into_iter()
            .map(|p| Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::InstallApk(p),
            })
            .collect(),
        Pick::Push { remote_dir } if !paths.is_empty() => vec![Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::Push {
                local: paths,
                remote_dir: remote_dir.clone(),
            },
        }],
        Pick::Push { .. } => vec![],
        Pick::Download { items, single } => paths
            .into_iter()
            .take(1)
            .map(|p| Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::Download {
                    items: items.clone(),
                    dest: if *single {
                        DownloadDest::File(p)
                    } else {
                        DownloadDest::Folder(p)
                    },
                },
            })
            .collect(),
        Pick::SaveHar {
            ids,
            credentials,
            epoch,
        } => paths
            .into_iter()
            .take(1)
            .map(|dest| {
                Command::Proxy(ProxyCommand::ExportHar {
                    ids: ids.clone(),
                    credentials: *credentials,
                    epoch: *epoch,
                    dest,
                })
            })
            .collect(),
        Pick::SaveSession { epoch, traces_of } => paths
            .into_iter()
            .take(1)
            .map(|dest| {
                Command::Proxy(ProxyCommand::SaveSession {
                    epoch: *epoch,
                    dest,
                    traces_of: traces_of.clone(),
                })
            })
            .collect(),
        Pick::OpenSession => paths
            .into_iter()
            .take(1)
            .map(|p| Command::Proxy(ProxyCommand::LoadSession(p)))
            .collect(),
        Pick::SaveFindings {
            epoch,
            device,
            filter,
        } => paths
            .into_iter()
            .take(1)
            .map(|dest| {
                Command::Proxy(ProxyCommand::ExportFindings {
                    epoch: *epoch,
                    device: device.clone(),
                    filter: filter.clone(),
                    dest,
                })
            })
            .collect(),
        Pick::SaveEndpoints {
            epoch,
            device,
            grouping,
            filter,
        } => paths
            .into_iter()
            .take(1)
            .map(|dest| {
                Command::Proxy(ProxyCommand::ExportEndpoints {
                    epoch: *epoch,
                    device: device.clone(),
                    grouping: *grouping,
                    filter: filter.clone(),
                    dest,
                })
            })
            .collect(),
        // The Apps tab opens the report's window and sends the command
        // (`analyze_apk`).
        Pick::AnalyzeApk | Pick::OpenRoute => vec![],
        // The chosen path goes to the tab (`payload_file`), not to a command.
        Pick::PayloadFile { .. } => vec![],
        // The chosen path goes to the Database view (`db_cell_file`).
        Pick::DbCellSave { .. } | Pick::DbCellOpen => vec![],
        Pick::SaveAssessmentReport { id, include, input } => paths
            .into_iter()
            .take(1)
            .map(|dest| {
                Command::Workspace(WorkspaceCommand::Report {
                    id: id.clone(),
                    dest,
                    include: include.clone(),
                    input: input.clone(),
                })
            })
            .collect(),
        // M7 F18: the core checks the pack, writes the write-up and the
        // pack; each answers with `Event::Lab`.
        Pick::OpenLabPack { id } => paths
            .into_iter()
            .take(1)
            .map(|path| {
                Command::Workspace(WorkspaceCommand::LoadLab {
                    id: id.clone(),
                    path,
                })
            })
            .collect(),
        Pick::SaveWriteUp { id, include, view } => paths
            .into_iter()
            .take(1)
            .map(|dest| {
                Command::Workspace(WorkspaceCommand::WriteUp {
                    id: id.clone(),
                    dest,
                    include: include.clone(),
                    view: view.clone(),
                })
            })
            .collect(),
        Pick::SaveLabPack { draft } => paths
            .into_iter()
            .take(1)
            .map(|dest| {
                Command::Workspace(WorkspaceCommand::SavePack {
                    draft: draft.0.clone(),
                    dest,
                })
            })
            .collect(),
        // The core checks the file (a plain session file within its caps).
        Pick::WorkspaceTrafficFile { id } => paths
            .into_iter()
            .take(1)
            .map(|src| {
                Command::Workspace(WorkspaceCommand::AddTrafficFile {
                    id: id.clone(),
                    src,
                })
            })
            .collect(),
        // The core copies a plain file in (no links or pipes, UTF-8, at
        // most 256 KiB).
        Pick::OpenScriptFile { request } => paths
            .into_iter()
            .take(1)
            .map(|p| Command::ScriptsRequest {
                request: *request,
                cmd: aemu_core::ScriptCommand::Import(p),
            })
            .collect(),
        Pick::SaveFridaOutput { run, filter } => paths
            .into_iter()
            .take(1)
            .map(|dest| {
                Command::Frida(aemu_core::FridaCommand::SaveOutput {
                    device: id.to_string(),
                    run: *run,
                    filter: filter.clone(),
                    dest,
                })
            })
            .collect(),
        // The core publishes the snapshot without overwriting anything.
        Pick::ExportDatabase { local, .. } => paths
            .into_iter()
            .take(1)
            .map(|dest| Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::ExportDatabaseFile {
                    local: local.clone(),
                    dest,
                },
            })
            .collect(),
    }
}

/// The name the save dialog offers for a one-file download: the device
/// file's name with every character that isn't a plain letter, digit, dot,
/// dash or underscore made `_` (the name is device text).
fn download_name(items: &[DownloadItem]) -> String {
    let name = items
        .first()
        .and_then(|i| i.path.rsplit('/').next())
        .unwrap_or_default();
    safe_name(name, "download")
}

/// `name` (device text) with every character that isn't a plain letter,
/// digit, dot, dash or underscore made `_`, at most 128 characters, no
/// leading dots; `fallback` when nothing is left.
fn safe_name(name: &str, fallback: &str) -> String {
    let safe: String = name
        .chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    match safe.trim_start_matches('.') {
        "" => fallback.to_owned(),
        s => s.to_owned(),
    }
}

/// The payload file chosen in `pick` for its Repeater tab: the tab and the
/// path (none: cancelled), or `None` for another picker.
pub fn payload_file(pick: &Pick, paths: &[PathBuf]) -> Option<(u64, Option<PathBuf>)> {
    match pick {
        Pick::PayloadFile { tab } => Some((*tab, paths.first().cloned())),
        _ => None,
    }
}

/// The route file chosen in `pick`, or `None` (cancelled, or another
/// picker).
pub fn route_file(pick: &Pick, paths: &[PathBuf]) -> Option<PathBuf> {
    match pick {
        Pick::OpenRoute => paths.first().cloned(),
        _ => None,
    }
}

/// The file chosen in a Database view's cell picker (none: cancelled), or
/// `None` for another picker.
pub fn db_cell_file(pick: &Pick, paths: &[PathBuf]) -> Option<Option<PathBuf>> {
    match pick {
        Pick::DbCellSave { .. } | Pick::DbCellOpen => Some(paths.first().cloned()),
        _ => None,
    }
}

/// The APK file chosen in `pick` to analyze, or `None` (cancelled, or
/// another picker).
pub fn analyze_apk(pick: &Pick, paths: &[PathBuf]) -> Option<PathBuf> {
    match pick {
        // The dialog's filter is advisory on some platforms.
        Pick::AnalyzeApk => paths
            .first()
            .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("apk")))
            .cloned(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picked_apk_file_is_analyzed_not_installed() {
        let paths = vec![PathBuf::from("a.apk")];
        assert_eq!(
            analyze_apk(&Pick::AnalyzeApk, &paths),
            Some(PathBuf::from("a.apk"))
        );
        assert_eq!(analyze_apk(&Pick::AnalyzeApk, &[]), None, "cancelled");
        assert_eq!(analyze_apk(&Pick::Apks, &paths), None);
        assert!(commands_for("d", &Pick::AnalyzeApk, paths).is_empty());
    }

    #[test]
    fn added_traffic_file_goes_to_its_workspace() {
        let pick = Pick::WorkspaceTrafficFile {
            id: "0123456789abcdef".into(),
        };
        assert!(!pick.is_traffic());
        assert!(commands_for("d", &pick, vec![]).is_empty(), "cancelled");
        let out = commands_for("d", &pick, vec![PathBuf::from("a.aemutraffic")]);
        assert!(matches!(
            out.as_slice(),
            [Command::Workspace(WorkspaceCommand::AddTrafficFile { id, src })]
                if id == "0123456789abcdef" && src == Path::new("a.aemutraffic")
        ));
    }

    #[test]
    fn import_takes_workspaces_and_traffic_recordings_only() {
        for name in ["a.aemuworkspace", "b.AEMUTRAFFIC", "c.aemutraffic"] {
            assert!(
                matches!(
                    import_command(PathBuf::from(name)),
                    Some(Command::Workspace(WorkspaceCommand::Import(p))) if p == std::path::Path::new(name)
                ),
                "{name}"
            );
        }
        for name in ["a.zip", "aemuworkspace", "a.aemuworkspace.txt"] {
            assert!(import_command(PathBuf::from(name)).is_none(), "{name}");
        }
    }

    #[test]
    fn export_is_a_new_workspace_file() {
        let dir = tempfile::tempdir().unwrap();
        // The extension is added when the dialog dropped it.
        assert_eq!(
            export_dest(dir.path().join("Bank app")),
            Ok(dir.path().join("Bank app.aemuworkspace"))
        );
        assert_eq!(
            export_dest(dir.path().join("b.AEMUWORKSPACE")),
            Ok(dir.path().join("b.AEMUWORKSPACE"))
        );
        // An existing file (or the one the added extension names) is refused.
        std::fs::write(dir.path().join("c.aemuworkspace"), "x").unwrap();
        assert_eq!(
            export_dest(dir.path().join("c.aemuworkspace")),
            Err(EXPORT_EXISTS)
        );
        assert_eq!(export_dest(dir.path().join("c")), Err(EXPORT_EXISTS));
        assert!(EXPORT_EXISTS.contains("already exists"));
    }

    #[test]
    fn each_picked_apk_is_installed() {
        let out = commands_for(
            "d",
            &Pick::Apks,
            vec![PathBuf::from("a.apk"), PathBuf::from("b.apk")],
        );
        assert!(matches!(
            out.as_slice(),
            [
                Command::Tool { id, cmd: ToolCommand::InstallApk(a) },
                Command::Tool { cmd: ToolCommand::InstallApk(b), .. },
            ] if id == "d" && a == &PathBuf::from("a.apk") && b == &PathBuf::from("b.apk")
        ));
        assert!(
            commands_for("d", &Pick::Apks, vec![]).is_empty(),
            "cancelled"
        );
    }

    #[test]
    fn picked_files_are_pushed_in_one_command() {
        let pick = Pick::Push {
            remote_dir: "/sdcard".into(),
        };
        let out = commands_for("d", &pick, vec![PathBuf::from("a"), PathBuf::from("b")]);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { id, cmd: ToolCommand::Push { local, remote_dir } }]
                if id == "d" && local.len() == 2 && remote_dir == "/sdcard"
        ));
        assert!(commands_for("d", &pick, vec![]).is_empty(), "cancelled");
    }

    #[test]
    fn a_download_goes_to_the_picked_file_or_folder() {
        let items = vec![DownloadItem {
            path: "/sdcard/a.txt".into(),
            folder: false,
        }];
        let one = Pick::Download {
            items: items.clone(),
            single: true,
        };
        let out = commands_for("d", &one, vec![PathBuf::from("/tmp/a.txt")]);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { id, cmd: ToolCommand::Download { items: i, dest: DownloadDest::File(p) } }]
                if id == "d" && *i == items && p == &PathBuf::from("/tmp/a.txt")
        ));
        let many = Pick::Download {
            items: items.clone(),
            single: false,
        };
        let out = commands_for("d", &many, vec![PathBuf::from("/tmp")]);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { cmd: ToolCommand::Download { dest: DownloadDest::Folder(p), .. }, .. }]
                if p == &PathBuf::from("/tmp")
        ));
        assert!(commands_for("d", &one, vec![]).is_empty(), "cancelled");
    }

    #[test]
    fn the_offered_download_name_is_plain() {
        let name = |p: &str| {
            download_name(&[DownloadItem {
                path: p.into(),
                folder: false,
            }])
        };
        assert_eq!(name("/sdcard/a.txt"), "a.txt");
        assert_eq!(name("/x/\u{202e}t xt"), "_t_xt");
        assert_eq!(name("/x/.."), "download");
    }
}
