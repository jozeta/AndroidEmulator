//! Patch and re-sign (M7 F19, D19.1 and D19.6 to D19.8): one class of a
//! workbench session is edited as smali, built (assembled, the DEX rebuilt
//! and self-checked, the diff made), then written as a patched copy of the
//! app signed with the local key, its splits re-signed unchanged with the
//! same key, and installed after the uninstall confirm.
//!
//! - **Pipeline** (`write_patched`): repack each APK (the changed DEX in
//!   the base or the split that holds it, every other APK unchanged) into
//!   an owner-only work folder, sign it to `<final>.tmp` beside its final
//!   name in `<data>/patched/` (a stale `.tmp` removed first, as `sign_apk`
//!   never overwrites), verify it with our own verifier against our
//!   certificate, and only once every file passed, hard-link (or rename)
//!   each into place, splits first and the base last. Any failure (a ZIP64
//!   split, a failed check) leaves nothing under `<data>/patched/`.
//! - **The session's copy is never changed**: it is only read.
//! - **`<data>/patched/` is never cleaned automatically** (D19.1): only the
//!   user's Delete removes a file there; the start-up sweep takes only our
//!   own `.tmp` leftovers.
//! - **The key** is read into `SecretBytes` per signing and dropped after
//!   (`signkey.rs`); no type here holds it, and `Debug` shows lengths only.
//! - **Hostile input**: the APKs, the smali text and the device's answers.
//!   Parsers are bounded and run inside `catch_unwind`; texts are made
//!   plain.

mod install;
mod signkey;
#[cfg(test)]
mod tests;

pub use install::{
    APP_CHANGED, INSTALLED_NEWER, InstallFacts, Installed, MIN_INSTALL_API, NEEDS_ANDROID_7,
    OLDER_TICK, SET_CHANGED, UNINSTALLED_NOTE, api_supported, install_confirm, install_failure,
    parse_installed,
};
pub use signkey::{
    APK_SIGNING_ACCOUNT, CERT_FILE, CERT_YEARS, CREATE_KEY_CONFIRM, NO_KEY, PatchError,
    REPLACE_KEY_CONFIRM, SIGNING_CN, create_signing_key, replace_signing_key, signing_cert_der,
};

use crate::diff::{Diff, DiffLine, line_diff};
use crate::state::{SharedCore, uerr};
use crate::workbench::WorkbenchId;
use crate::{Event, tools::RemoveOnDrop};
use aemu_apk::{ReplaceSummary, SmaliError, Verified, VerifyError};
use aemu_sdk::UserError;
use signkey::SigningKey;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;

/// The prefix of the owner-only work folders in `<data>/tmp` that hold the
/// unsigned repacks (swept at start when left by a crash).
pub(crate) const WORK_PREFIX: &str = "patch-";
/// The most splits written beside one patched base.
pub const MAX_PATCHED_SPLITS: usize = aemu_apk::MAX_SPLITS;
/// The most files the Patched APKs list shows.
pub const MAX_LISTED: usize = 10_000;
/// How old an own `.tmp` in `<data>/patched/` must be before the start-up
/// sweep removes it.
pub(crate) const TMP_LEFTOVER_AGE: Duration = Duration::from_secs(10 * 60);
/// The answer of Create before a Build.
pub const BUILD_FIRST: &str = "Build the class first";
/// Install's refusal of a set that isn't signed with the local key.
pub const NOT_LOCAL_KEY: &str = "This patched APK isn't signed with your local key";

/// A patch command; each is answered by `Event::Patch` with the command's
/// `request` (0 for commands without one).
#[derive(Clone)]
pub enum PatchCommand {
    /// Makes the local signing key after the user's confirm
    /// ([`CREATE_KEY_CONFIRM`]): `Key`.
    CreateKey,
    /// Replaces the key after the warning ([`REPLACE_KEY_CONFIRM`]): `Key`.
    ReplaceKey,
    /// Writes the public certificate to `dest` (the user's pick):
    /// `Exported`.
    ExportCertificate { dest: PathBuf },
    /// Assembles `smali` as class `class` (its descriptor) of workbench
    /// `id`, rebuilds its DEX and shows the result: `Built`.
    Build {
        id: WorkbenchId,
        class: String,
        smali: String,
        request: u64,
    },
    /// The editor's text for class `class` (its descriptor) of workbench
    /// `id`: its whole plain smali (every method, real names, no notes, no
    /// annotations), the text Build diffs against: `Source`.
    Source {
        id: WorkbenchId,
        class: String,
        request: u64,
    },
    /// Writes the last build as a patched, signed copy: `Created`.
    Create { id: WorkbenchId, request: u64 },
    /// The files in `<data>/patched/`: `List`.
    List,
    /// Deletes one file there (after the UI's confirm naming it): `List`.
    Delete(PathBuf),
    /// Shows one file there in the file manager.
    Reveal(PathBuf),
    /// "Save a copy…": copies one file there to `dest` (the user's pick,
    /// which the save dialog let them replace): `Saved`.
    SaveCopy { apk: PathBuf, dest: PathBuf },
    /// What the install confirm says for the patched base `apk` on
    /// `device`: `InstallFacts`.
    InstallFacts { device: String, apk: PathBuf },
    /// Installs the patched base `apk` with its re-signed splits found
    /// beside it, after the confirm `InstallFacts` gave: `package` and
    /// `patched` are the set it named, `confirmed_installed` the installed
    /// app it showed (`InstallFacts.installed`: its version and signers;
    /// `None` when it showed the app as not installed, so it named no
    /// uninstall). When the set read now is another, Install is refused
    /// with [`SET_CHANGED`]; when the device shows anything else now, with
    /// [`APP_CHANGED`], before anything runs; otherwise `pm uninstall` runs
    /// only when the confirm named it. `Installed`.
    Install {
        device: String,
        apk: PathBuf,
        package: String,
        patched: u64,
        confirmed_installed: Option<Installed>,
        accept_older: bool,
    },
}

impl fmt::Debug for PatchCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = |p: &Path| p.as_os_str().len();
        match self {
            PatchCommand::CreateKey => write!(f, "CreateKey"),
            PatchCommand::ReplaceKey => write!(f, "ReplaceKey"),
            PatchCommand::ExportCertificate { dest } => {
                write!(f, "ExportCertificate({} bytes)", len(dest))
            }
            PatchCommand::Build {
                id,
                class,
                smali,
                request,
            } => write!(
                f,
                "Build({}, class: {} bytes, smali: {} bytes, request: {request})",
                id.0,
                class.len(),
                smali.len()
            ),
            PatchCommand::Source { id, class, request } => write!(
                f,
                "Source({}, class: {} bytes, request: {request})",
                id.0,
                class.len()
            ),
            PatchCommand::Create { id, request } => {
                write!(f, "Create({}, request: {request})", id.0)
            }
            PatchCommand::List => write!(f, "List"),
            PatchCommand::Delete(p) => write!(f, "Delete({} bytes)", len(p)),
            PatchCommand::Reveal(p) => write!(f, "Reveal({} bytes)", len(p)),
            PatchCommand::SaveCopy { apk, dest } => write!(
                f,
                "SaveCopy(apk: {} bytes, dest: {} bytes)",
                len(apk),
                len(dest)
            ),
            PatchCommand::InstallFacts { device, apk } => write!(
                f,
                "InstallFacts(device: {} bytes, apk: {} bytes)",
                device.len(),
                len(apk)
            ),
            PatchCommand::Install {
                device,
                apk,
                package,
                patched,
                confirmed_installed,
                accept_older,
            } => write!(
                f,
                "Install(device: {} bytes, apk: {} bytes, package: {} bytes, patched: {patched}, confirmed_installed: {:?}, accept_older: {accept_older})",
                device.len(),
                len(apk),
                package.len(),
                confirmed_installed.as_ref().map(|i| i.version_code)
            ),
        }
    }
}

/// A build's result: the line diff of the class's smali before (`old`)
/// and after (`new`, printed again from the rebuilt DEX), both plain, and
/// what changed. `too_different`: the texts were too far apart for a line
/// diff (`diff` is empty then).
#[derive(Clone, PartialEq, Eq)]
pub struct BuildPreview {
    pub diff: Vec<DiffLine>,
    pub summary: ReplaceSummary,
    pub old: String,
    pub new: String,
    pub too_different: bool,
}

impl fmt::Debug for BuildPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BuildPreview(diff: {} lines, {:?}, old: {} bytes, new: {} bytes, too_different: {})",
            self.diff.len(),
            self.summary,
            self.old.len(),
            self.new.len(),
            self.too_different
        )
    }
}

/// The editor's text for one class ([`PatchCommand::Source`]), and what
/// the Create confirm names: the app's package and versionCode and the
/// patched folder.
#[derive(Clone, PartialEq, Eq)]
pub struct EditSource {
    /// The class's descriptor.
    pub class: String,
    /// Its whole plain smali.
    pub smali: String,
    pub package: String,
    pub version_code: u64,
    /// `<data>/patched/`.
    pub folder: PathBuf,
}

impl fmt::Debug for EditSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EditSource(class: {} bytes, smali: {} bytes, package: {} bytes, version_code: {}, folder: {} bytes)",
            self.class.len(),
            self.smali.len(),
            self.package.len(),
            self.version_code,
            self.folder.as_os_str().len()
        )
    }
}

/// A patch answer.
#[derive(Clone)]
pub enum PatchUpdate {
    /// The editor's text.
    Source(EditSource),
    /// The build's diff and summary, or the assembler's errors (each with
    /// its line).
    Built(Result<BuildPreview, Vec<SmaliError>>),
    /// The patched base APK (its splits beside it).
    Created(PathBuf),
    /// The files in `<data>/patched/` with their sizes, by name, and the
    /// folder's total.
    List {
        files: Vec<(PathBuf, u64)>,
        total: u64,
    },
    InstallFacts(InstallFacts),
    Installed,
    Failed(UserError),
    /// Whether a signing key is there (after CreateKey and ReplaceKey).
    Key {
        present: bool,
    },
    /// The certificate was written there.
    Exported(PathBuf),
    /// "Save a copy…" wrote the copy there.
    Saved(PathBuf),
}

impl fmt::Debug for PatchUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatchUpdate::Source(s) => write!(f, "Source({s:?})"),
            PatchUpdate::Built(Ok(p)) => write!(f, "Built({p:?})"),
            PatchUpdate::Built(Err(errs)) => write!(f, "Built({} errors)", errs.len()),
            PatchUpdate::Created(p) => write!(f, "Created({} bytes)", p.as_os_str().len()),
            PatchUpdate::List { files, total } => {
                write!(f, "List({} files, total: {total})", files.len())
            }
            PatchUpdate::InstallFacts(x) => write!(
                f,
                "InstallFacts(package: {} bytes, patched: {}, installed: {:?}, splits: {}, needs_tick: {})",
                x.package.len(),
                x.patched,
                x.installed.as_ref().map(|i| i.version_code),
                x.splits,
                x.needs_tick
            ),
            PatchUpdate::Installed => write!(f, "Installed"),
            PatchUpdate::Failed(e) => write!(f, "Failed({e:?})"),
            PatchUpdate::Key { present } => write!(f, "Key(present: {present})"),
            PatchUpdate::Exported(p) => write!(f, "Exported({} bytes)", p.as_os_str().len()),
            PatchUpdate::Saved(p) => write!(f, "Saved({} bytes)", p.as_os_str().len()),
        }
    }
}

/// The last successful build of a session: where its DEX lives in the app
/// (APK index, exact entry name) and the rebuilt DEX's file in the session
/// folder.
#[derive(Clone)]
pub(crate) struct Pending {
    pub(crate) apk: usize,
    pub(crate) entry: String,
    pub(crate) dex: PathBuf,
}

/// `<package>-<versionCode>-<YYYYMMDDTHHMMSS>.apk`, the stamp in UTC.
pub fn patched_name(package: &str, version_code: u64, now: OffsetDateTime) -> String {
    format!("{}.apk", patched_stem(package, version_code, now))
}

fn patched_stem(package: &str, version_code: u64, now: OffsetDateTime) -> String {
    let t = now.to_offset(time::UtcOffset::UTC);
    format!(
        "{package}-{version_code}-{:04}{:02}{:02}T{:02}{:02}{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// The file name of split `k` (from 1) of the patched base `stem`.
fn split_name(stem: &str, k: usize) -> String {
    format!("{stem}-split{k}.apk")
}

/// The confirm of "Create patched APK…" (D19.1).
pub fn create_confirm(app: &str, path: &Path) -> String {
    let app = aemu_adb::sanitize_line(app, false);
    let path = aemu_adb::sanitize_line(&path.display().to_string(), false);
    format!(
        "Write a patched copy of `{app}` signed with your local debug key to `{path}`? The original is kept."
    )
}

fn send(core: &SharedCore, request: u64, update: PatchUpdate) {
    core.emit(Event::Patch { request, update });
}

fn failed(e: UserError) -> PatchUpdate {
    PatchUpdate::Failed(e)
}

/// Runs `job` on a blocking thread; a panic is an error.
async fn blocking<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, UserError> + Send + 'static,
) -> Result<T, UserError> {
    match tokio::task::spawn_blocking(move || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(job))
    })
    .await
    {
        Ok(Ok(r)) => r,
        _ => Err(uerr("The patch step stopped", "Nothing was written.", "")),
    }
}

/// Handles a patch command in the background.
pub(crate) fn handle(core: &SharedCore, cmd: PatchCommand) {
    let c = core.clone();
    tokio::spawn(async move { run(&c, cmd).await });
}

pub(crate) async fn run(core: &SharedCore, cmd: PatchCommand) {
    let (request, update) = match cmd {
        PatchCommand::CreateKey | PatchCommand::ReplaceKey => {
            let replace = matches!(cmd, PatchCommand::ReplaceKey);
            let keys = Arc::clone(&core.keys);
            let cert = cert_path(&core.paths);
            let done = blocking(move || {
                let r = if replace {
                    replace_signing_key(&*keys, &cert)
                } else {
                    create_signing_key(&*keys, &cert)
                };
                r.map_err(|e| e.user())?;
                Ok(signkey::key_present(&*keys, &cert))
            })
            .await;
            (
                0,
                done.map_or_else(failed, |present| PatchUpdate::Key { present }),
            )
        }
        PatchCommand::ExportCertificate { dest } => {
            let cert = cert_path(&core.paths);
            let keys = Arc::clone(&core.keys);
            let done = blocking(move || {
                if !signkey::key_present(&*keys, &cert) {
                    return Err(PatchError::NoKey.user());
                }
                let der = signing_cert_der(&cert).map_err(|e| e.user())?;
                crate::proxy::write_replacing(&dest, |out| {
                    std::io::Write::write_all(out, &der).map_err(|e| e.to_string())
                })
                .map_err(|e| uerr("Couldn't save the certificate", "Choose another place.", e))?;
                Ok(dest)
            })
            .await;
            (0, done.map_or_else(failed, PatchUpdate::Exported))
        }
        PatchCommand::Build {
            id,
            class,
            smali,
            request,
        } => (
            request,
            build(core, id, class, smali, request)
                .await
                .unwrap_or_else(failed),
        ),
        PatchCommand::Source { id, class, request } => (
            request,
            source(core, id, class, request)
                .await
                .map_or_else(failed, PatchUpdate::Source),
        ),
        PatchCommand::Create { id, request } => (
            request,
            create(core, id)
                .await
                .map_or_else(failed, PatchUpdate::Created),
        ),
        PatchCommand::List => {
            let dir = core.paths.patched.clone();
            (0, blocking(move || list(&dir)).await.unwrap_or_else(failed))
        }
        PatchCommand::Delete(path) => {
            let dir = core.paths.patched.clone();
            let done = blocking(move || {
                let path = checked_patched(&dir, &path)?;
                // A base goes with its splits (they can't be installed
                // without it); the base last.
                let set = patched_set(&dir, &path).unwrap_or_else(|_| vec![path]);
                for p in set.iter().rev() {
                    std::fs::remove_file(p).map_err(|e| {
                        uerr(
                            "Couldn't delete the patched APK",
                            "Try again.",
                            e.to_string(),
                        )
                    })?;
                }
                list(&dir)
            })
            .await;
            (0, done.unwrap_or_else(failed))
        }
        PatchCommand::Reveal(path) => {
            let dir = core.paths.patched.clone();
            let done = blocking(move || {
                let path = checked_patched(&dir, &path)?;
                if aemu_platform::reveal_in_file_manager(&path) {
                    Ok(())
                } else {
                    Err(uerr(
                        "Couldn't show the file",
                        "Open the folder yourself.",
                        "",
                    ))
                }
            })
            .await;
            match done {
                Ok(()) => return,
                Err(e) => (0, failed(e)),
            }
        }
        PatchCommand::SaveCopy { apk, dest } => {
            let dir = core.paths.patched.clone();
            let done = blocking(move || {
                let path = checked_patched(&dir, &apk)?;
                let mut from = std::fs::File::open(&path).map_err(|e| {
                    uerr("Couldn't read the patched APK", "Try again.", e.to_string())
                })?;
                crate::proxy::write_replacing(&dest, |out| {
                    std::io::copy(&mut from, out)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                })
                .map_err(|e| uerr("Couldn't save the copy", "Choose another place.", e))?;
                Ok(dest)
            })
            .await;
            (0, done.map_or_else(failed, PatchUpdate::Saved))
        }
        PatchCommand::InstallFacts { device, apk } => (
            0,
            install_facts(core, &device, &apk)
                .await
                .map_or_else(failed, PatchUpdate::InstallFacts),
        ),
        PatchCommand::Install {
            device,
            apk,
            package,
            patched,
            confirmed_installed,
            accept_older,
        } => (
            0,
            install(
                core,
                &device,
                &apk,
                (&package, patched),
                confirmed_installed.as_ref(),
                accept_older,
            )
            .await
            .map_or_else(failed, |()| PatchUpdate::Installed),
        ),
    };
    send(core, request, update);
}

fn cert_path(paths: &aemu_platform::AppPaths) -> PathBuf {
    paths.signing.join(CERT_FILE)
}

// ---- build ----

/// Answers every reference with index 0, so a method can be assembled
/// before the DEX writer has its final indexes: the checks that need no
/// index (registers, branches, payloads, tries) report their lines.
struct NoIds;

impl aemu_apk::IdResolver for NoIds {
    fn string(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn type_(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn field(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn method(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn proto(&self, _: &str) -> Option<u32> {
        Some(0)
    }
    fn call_site(&self, _: &aemu_apk::CallSiteAst) -> Option<u32> {
        Some(0)
    }
    fn method_handle(&self, _: &aemu_apk::MethodHandleAst) -> Option<u32> {
        Some(0)
    }
}

/// What a build job gives back.
enum Built {
    Ok {
        preview: Box<BuildPreview>,
        dex: Vec<u8>,
    },
    Smali(Vec<SmaliError>),
}

/// Assembles, rebuilds and diffs (blocking; the input is hostile).
fn build_job(
    class: &str,
    smali: &str,
    src: crate::workbench::PatchSource,
) -> Result<Built, UserError> {
    let ast = match aemu_apk::parse_class(smali, class) {
        Ok(a) => a,
        Err(errs) => return Ok(Built::Smali(errs)),
    };
    let mut errs = Vec::new();
    for m in ast.methods.iter().filter(|m| m.regs.is_some()) {
        if let Err(e) = aemu_apk::encode_method(m, &NoIds) {
            errs.extend(e);
            if errs.len() >= aemu_apk::MAX_ERRORS {
                errs.truncate(aemu_apk::MAX_ERRORS);
                break;
            }
        }
    }
    if !errs.is_empty() {
        return Ok(Built::Smali(errs));
    }
    let (dex, summary) = aemu_apk::rebuild_with_class(&src.dex, ast).map_err(|e| {
        uerr(
            format!("Couldn't build the patched class: {e}"),
            "Nothing was changed. Undo the edit that needs it, or patch the app with another tool.",
            "",
        )
    })?;
    let shared: Arc<[u8]> = Arc::from(dex.as_slice());
    let new = aemu_apk::parse_dex(shared)
        .ok()
        .and_then(|mut v| v.pop())
        .and_then(|d| {
            (0..d.class_def_count())
                .find(|&i| {
                    d.class_def(i as u32)
                        .and_then(|c| d.type_descriptor(c.class))
                        .as_deref()
                        == Some(class)
                })
                .map(|i| crate::workbench::whole_class_smali(&d, i))
        })
        .ok_or_else(|| {
            uerr(
                format!(
                    "{}",
                    aemu_apk::WriteError::SelfCheck(aemu_adb::sanitize_line(class, false))
                ),
                "Nothing was changed.",
                "",
            )
        })?;
    let (diff, too_different) = match line_diff(&src.old_smali, &new) {
        Diff::Lines(lines) => (lines, false),
        Diff::TooDifferent { .. } => (Vec::new(), true),
    };
    Ok(Built::Ok {
        preview: Box::new(BuildPreview {
            diff,
            summary,
            old: src.old_smali,
            new,
            too_different,
        }),
        dex,
    })
}

async fn build(
    core: &SharedCore,
    id: WorkbenchId,
    class: String,
    smali: String,
    request: u64,
) -> Result<PatchUpdate, UserError> {
    let ps = crate::workbench::patch_session(core, id)?;
    let _turn = ps.turn().await;
    let src = ps.source(core, id, request, class.clone()).await?;
    let (apk, entry) = (src.apk, src.entry.clone());
    let job_class = class;
    let built = tokio::time::timeout(
        crate::workbench::BUILD_LIMIT,
        blocking(move || build_job(&job_class, &smali, src)),
    )
    .await
    .map_err(|_| {
        uerr(
            "The build took too long",
            "Nothing was changed. Try a smaller class.",
            format!(
                "more than {} seconds",
                crate::workbench::BUILD_LIMIT.as_secs()
            ),
        )
    })??;
    let (preview, dex) = match built {
        Built::Smali(errs) => return Ok(PatchUpdate::Built(Err(errs))),
        Built::Ok { preview, dex } => (preview, dex),
    };
    if ps.is_closed() {
        return Err(uerr("The workbench was closed", "", ""));
    }
    let root = ps.root();
    let path = blocking(move || {
        let path = root.join(format!("patch-{}.dex", crate::tools::fresh_marker()));
        let mut f = aemu_platform::create_owner_only_file(&path)
            .map_err(|e| uerr("Couldn't keep the build", "Try again.", e.to_string()))?;
        let mut guard = RemoveOnDrop::new(&path);
        std::io::Write::write_all(&mut f, &dex)
            .and_then(|()| f.sync_all())
            .map_err(|e| uerr("Couldn't keep the build", "Try again.", e.to_string()))?;
        guard.disarm();
        Ok(path)
    })
    .await?;
    let old = ps.pending().replace(Pending {
        apk,
        entry,
        dex: path,
    });
    if let Some(old) = old {
        let _ = std::fs::remove_file(old.dex);
    }
    Ok(PatchUpdate::Built(Ok(*preview)))
}

// ---- the editor's text ----

/// The editor's text for `class` and the Create confirm's facts.
async fn source(
    core: &SharedCore,
    id: WorkbenchId,
    class: String,
    request: u64,
) -> Result<EditSource, UserError> {
    let ps = crate::workbench::patch_session(core, id)?;
    let _turn = ps.turn().await;
    let src = ps.source(core, id, request, class.clone()).await?;
    let base = ps
        .apk_paths()
        .into_iter()
        .next()
        .ok_or_else(|| uerr("This workbench has no APK", "", ""))?;
    let (package, version_code) = blocking(move || base_facts(&base)).await?;
    Ok(EditSource {
        class,
        smali: src.old_smali,
        package,
        version_code,
        folder: core.paths.patched.clone(),
    })
}

// ---- create ----

/// The base APK's package name and versionCode, from its manifest (a
/// split, or a manifest that can't be read, is refused).
pub(crate) fn base_facts(path: &Path) -> Result<(String, u64), UserError> {
    let unreadable = |e: String| {
        uerr(
            "Couldn't read the app's manifest",
            "Nothing was written.",
            e,
        )
    };
    let read = || -> Result<(String, u64), UserError> {
        let mut apk = aemu_apk::open_apk(path).map_err(|e| unreadable(e.to_string()))?;
        let bytes = apk
            .read_entry("AndroidManifest.xml", aemu_apk::MAX_MANIFEST_BYTES)
            .map_err(|e| unreadable(e.to_string()))?;
        let root = aemu_apk::parse_axml(&bytes).map_err(|e| unreadable(e.to_string()))?;
        if root
            .attrs
            .iter()
            .any(|a| a.namespace.is_none() && a.local() == "split")
        {
            return Err(uerr(
                "The first APK of this workbench is a split",
                "Open the app's base APK.",
                "",
            ));
        }
        let res = apk
            .read_entry("resources.arsc", aemu_apk::MAX_ARSC_BYTES)
            .and_then(|b| aemu_apk::parse_arsc(&b))
            .ok();
        let m = aemu_apk::manifest_from_xml(&root, res.as_ref())
            .map_err(|e| unreadable(e.to_string()))?;
        if !aemu_adb::valid_package_name(&m.package) {
            return Err(unreadable("no valid package name".into()));
        }
        Ok((m.package, m.version_code.unwrap_or(0)))
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(read))
        .unwrap_or_else(|_| Err(unreadable(String::new())))
}

async fn create(core: &SharedCore, id: WorkbenchId) -> Result<PathBuf, UserError> {
    let ps = crate::workbench::patch_session(core, id)?;
    let _turn = ps.turn().await;
    let pending = ps
        .pending()
        .clone()
        .ok_or_else(|| uerr(BUILD_FIRST, "Edit the class's smali and click Build.", ""))?;
    let apks = ps.apk_paths();
    let keys = Arc::clone(&core.keys);
    let paths = core.paths.clone();
    blocking(move || {
        let _key_turn = signkey::KEY_TURN.lock().unwrap_or_else(|e| e.into_inner());
        let key = signkey::load_signing_key(&*keys, &cert_path(&paths)).map_err(|e| e.user())?;
        let base = apks
            .first()
            .ok_or_else(|| uerr("This workbench has no APK", "", ""))?;
        let (package, version) = base_facts(base)?;
        let dex = read_capped(&pending.dex, aemu_apk::MAX_OUT_DEX)?;
        let mut inputs: Vec<PatchInput> = apks.iter().map(|p| (p.clone(), Vec::new())).collect();
        let slot = inputs
            .get_mut(pending.apk)
            .ok_or_else(|| uerr("The built class's APK is gone", BUILD_FIRST, ""))?;
        slot.1.push((pending.entry.clone(), dex));
        let stem = patched_stem(&package, version, OffsetDateTime::now_utc());
        let finals = write_patched(
            &paths.patched,
            &paths.tmp,
            &stem,
            &key,
            inputs,
            &aemu_apk::verify_apk,
        )?;
        finals
            .into_iter()
            .next()
            .ok_or_else(|| uerr("Nothing was written", "", ""))
    })
    .await
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, UserError> {
    let gone = |e: String| uerr("The build is gone", "Build the class again.", e);
    let mut out = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(cap.saturating_add(1)).read_to_end(&mut out))
        .map_err(|e| gone(e.to_string()))?;
    if out.len() as u64 > cap {
        return Err(gone("too large".into()));
    }
    Ok(out)
}

/// One APK of a patch and its replaced entries (exact name, new bytes).
pub(crate) type PatchInput = (PathBuf, Vec<(String, Vec<u8>)>);

/// Removes every listed file when dropped, unless taken.
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn not_written(title: impl Into<String>, details: impl Into<String>) -> UserError {
    uerr(title, "Nothing was written to the patched folder.", details)
}

/// `final` with `.tmp` added: where its signed file is written first.
fn tmp_of(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Puts the verified `tmp` at `dest`: a hard link (never over anything),
/// or a rename where links don't work and `dest` is still free.
fn place(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        Err(e) => {
            if std::fs::symlink_metadata(dest).is_ok() {
                return Err(e);
            }
            std::fs::rename(tmp, dest)
        }
    }
}

/// The patch pipeline (blocking): each `(apk, replacements)` of `inputs`
/// (the base first) is repacked into an owner-only work folder under
/// `work_parent`, signed with `key` to `<final>.tmp` in `patched`, checked
/// by `verify` (and against `key`'s certificate), and, once every file
/// passed, put in place as `<stem>.apk` and `<stem>-split<k>.apk` (splits
/// first). Returns the final paths, base first. On any failure nothing is
/// left in `patched`.
pub(crate) fn write_patched(
    patched: &Path,
    work_parent: &Path,
    stem: &str,
    key: &SigningKey,
    inputs: Vec<PatchInput>,
    verify: &dyn Fn(&Path) -> Result<Verified, VerifyError>,
) -> Result<Vec<PathBuf>, UserError> {
    if inputs.len() > MAX_PATCHED_SPLITS.saturating_add(1) {
        return Err(not_written("The app has too many splits", ""));
    }
    aemu_platform::ensure_owner_only_dir(patched)
        .map_err(|e| not_written("Couldn't make the patched folder", e.to_string()))?;
    let finals: Vec<PathBuf> = (0..inputs.len())
        .map(|k| {
            if k == 0 {
                patched.join(format!("{stem}.apk"))
            } else {
                patched.join(split_name(stem, k))
            }
        })
        .collect();
    if finals.iter().any(|f| std::fs::symlink_metadata(f).is_ok()) {
        return Err(not_written(
            "A patched APK with this name exists already",
            "Wait a second and try again.",
        ));
    }
    std::fs::create_dir_all(work_parent)
        .map_err(|e| not_written("Couldn't make a temporary folder", e.to_string()))?;
    let work = crate::tools::new_private_dir(
        work_parent,
        &format!("{WORK_PREFIX}{}", crate::tools::fresh_marker()),
    )
    .map_err(|e| not_written("Couldn't make a temporary folder", e.to_string()))?;
    let _work = RemoveOnDrop::new(&work);
    let cert_sha = crate::view::sha256_hex(&key.cert);
    let mut tmps = Cleanup(Vec::new());
    for (k, ((src, replace), dest)) in inputs.into_iter().zip(&finals).enumerate() {
        let unsigned = work.join(format!("u-{k}.apk"));
        let mut out = aemu_platform::create_owner_only_file(&unsigned)
            .map_err(|e| not_written("Couldn't make a temporary file", e.to_string()))?;
        aemu_apk::repack(&src, &replace, &mut out).map_err(|e| match e {
            aemu_apk::ZipWriteError::TooLarge => not_written(
                "Too large to repack",
                "The app or one of its splits uses ZIP64 or has more than 65,535 entries.",
            ),
            e => not_written("Couldn't repack the APK", e.to_string()),
        })?;
        drop(out);
        let tmp = tmp_of(dest);
        if std::fs::symlink_metadata(&tmp).is_ok() {
            std::fs::remove_file(&tmp)
                .map_err(|e| not_written("Couldn't remove an old temporary file", e.to_string()))?;
        }
        tmps.0.push(tmp.clone());
        aemu_apk::sign_apk(&unsigned, &tmp, key.key.expose(), &key.cert)
            .map_err(|e| not_written("Couldn't sign the patched APK", e.to_string()))?;
        // `sign_apk` creates it owner-only.
        let _ = std::fs::remove_file(&unsigned);
        let checked = verify(&tmp).map_err(|e| {
            not_written(
                "The patched APK didn't pass its signature check",
                e.to_string(),
            )
        })?;
        if checked.cert_sha256 != cert_sha || !checked.v2 || !checked.v3 {
            return Err(not_written(
                "The patched APK didn't pass its signature check",
                "It isn't signed with the local key.",
            ));
        }
    }
    let mut placed = Cleanup(Vec::new());
    for (tmp, dest) in tmps.0.iter().zip(&finals).rev() {
        place(tmp, dest)
            .map_err(|e| not_written("Couldn't save the patched APK", e.to_string()))?;
        placed.0.push(dest.clone());
    }
    placed.0.clear();
    Ok(finals)
}

// ---- the patched folder ----

/// Whether `name` is one of our patched file names: `[A-Za-z0-9._-]`, not
/// hidden, ending in `.apk`.
fn patched_file_name(name: &str) -> bool {
    !name.starts_with('.')
        && name.len() > 4
        && name.ends_with(".apk")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `path` when it is a plain file (never a link) right in `dir` with one
/// of our names; refused otherwise.
fn checked_patched(dir: &Path, path: &Path) -> Result<PathBuf, UserError> {
    let refused = || uerr("That isn't a patched APK", "Choose one from the list.", "");
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| patched_file_name(n))
        .ok_or_else(refused)?;
    let parent = path.parent().ok_or_else(refused)?;
    let same = match (std::fs::canonicalize(parent), std::fs::canonicalize(dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !same {
        return Err(refused());
    }
    let path = dir.join(name);
    let meta = std::fs::symlink_metadata(&path).map_err(|_| refused())?;
    if !meta.is_file() {
        return Err(refused());
    }
    Ok(path)
}

/// The files in `dir` (our names, plain files), by name, with the total.
fn list(dir: &Path) -> Result<PatchUpdate, UserError> {
    let mut files = Vec::new();
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name();
            if !name.to_str().is_some_and(patched_file_name) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            total = total.saturating_add(meta.len());
            if files.len() < MAX_LISTED {
                files.push((e.path(), meta.len()));
            }
        }
    }
    files.sort();
    Ok(PatchUpdate::List { files, total })
}

/// The patched set of base `apk`: the base, then its splits found beside
/// it by the shared stem (`<stem>-split1.apk`, … up to the first missing).
pub(crate) fn patched_set(dir: &Path, apk: &Path) -> Result<Vec<PathBuf>, UserError> {
    let base = checked_patched(dir, apk)?;
    let stem = base
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".apk"))
        .filter(|s| !s.contains("-split"))
        .ok_or_else(|| uerr("That is a split", "Choose the patched base APK.", ""))?
        .to_owned();
    let mut set = vec![base];
    for k in 1..=MAX_PATCHED_SPLITS {
        let p = dir.join(split_name(&stem, k));
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => set.push(p),
            _ => break,
        }
    }
    Ok(set)
}

/// The patched set's package and versionCode, each file checked by our
/// verifier and signed by the local key, whose certificate's SHA-256 is
/// `local_cert` (blocking).
pub(crate) fn read_set(
    dir: &Path,
    apk: &Path,
    local_cert: &str,
) -> Result<(Vec<PathBuf>, String, u64), UserError> {
    let set = patched_set(dir, apk)?;
    let mut cert: Option<String> = None;
    for p in &set {
        let v = aemu_apk::verify_apk(p).map_err(|e| {
            uerr(
                "The patched APK didn't pass its signature check",
                "Create it again.",
                e.to_string(),
            )
        })?;
        if v.cert_sha256 != local_cert {
            return Err(uerr(
                NOT_LOCAL_KEY,
                "Create it again with this app, or install it another way.",
                "",
            ));
        }
        if cert.as_ref().is_some_and(|c| *c != v.cert_sha256) {
            return Err(uerr(
                "The patched APK and its splits are signed with different keys",
                "Create it again.",
                "",
            ));
        }
        cert = Some(v.cert_sha256);
    }
    let base = set
        .first()
        .ok_or_else(|| uerr("That isn't a patched APK", "", ""))?;
    let (package, version) = base_facts(base)?;
    Ok((set, package, version))
}

/// The device's AVD, refused below API 24.
fn device_checked(core: &SharedCore, device: &str) -> Result<aemu_avd::Avd, UserError> {
    let avd = crate::devices::find_avd(core, device)?;
    if !api_supported(&avd.api_level()) {
        return Err(uerr(
            NEEDS_ANDROID_7,
            "Install the patched build on a device with a newer Android version.",
            "",
        ));
    }
    Ok(avd)
}

async fn install_facts(
    core: &SharedCore,
    device: &str,
    apk: &Path,
) -> Result<InstallFacts, UserError> {
    let avd = device_checked(core, device)?;
    let (adb, serial, _) = crate::tools::plain_target(core, device).await?;
    let (set, package, patched) = local_set(core, apk).await?;
    let installed = install::installed_on(&adb, &serial, &package).await?;
    let (confirm, needs_tick) = install_confirm(
        &package,
        &avd.display_name,
        installed.as_ref().map(|i| i.version_code),
        patched,
    );
    Ok(InstallFacts {
        device: device.to_owned(),
        apk: apk.to_path_buf(),
        package,
        patched,
        splits: set.len().saturating_sub(1),
        installed,
        confirm,
        needs_tick,
    })
}

/// The patched set of `apk`, checked against the local certificate
/// ([`read_set`]); no certificate is "no key".
async fn local_set(
    core: &SharedCore,
    apk: &Path,
) -> Result<(Vec<PathBuf>, String, u64), UserError> {
    let (dir, apk_path, cert) = (
        core.paths.patched.clone(),
        apk.to_path_buf(),
        cert_path(&core.paths),
    );
    blocking(move || {
        let der = signing_cert_der(&cert).map_err(|_| PatchError::NoKey.user())?;
        read_set(&dir, &apk_path, &crate::view::sha256_hex(&der))
    })
    .await
}

/// Installs after the confirm: everything is read again here (the device
/// may have stopped, the set or the app changed: refused when the set isn't
/// `confirmed_set`, the package and patched version the confirm named, and
/// [`install::install_on`] refuses when the device shows other than
/// `confirmed_installed`), and an installed newer version needs
/// `accept_older`.
async fn install(
    core: &SharedCore,
    device: &str,
    apk: &Path,
    confirmed_set: (&str, u64),
    confirmed_installed: Option<&Installed>,
    accept_older: bool,
) -> Result<(), UserError> {
    device_checked(core, device)?;
    let (adb, serial, _) = crate::tools::plain_target(core, device).await?;
    let (set, package, patched) = local_set(core, apk).await?;
    install::set_matches_confirm(&package, patched, confirmed_set.0, confirmed_set.1)?;
    let done = install::install_on(
        &adb,
        &serial,
        &package,
        patched,
        &set,
        confirmed_installed,
        accept_older,
    )
    .await;
    if install::uninstall_ran(&done, confirmed_installed.is_some()) {
        // The app's uid is free now: a redirect of it ends (D21.8).
        crate::redirect::package_gone(core, device, &package).await;
    }
    done
}

/// Removes our own `.tmp` files in `<data>/patched/` that a crash left,
/// older than [`TMP_LEFTOVER_AGE`]; nothing else there is ever removed
/// automatically (D19.1). Blocking.
pub(crate) fn sweep_patched(dir: &Path) {
    sweep_patched_at(dir, SystemTime::now());
}

pub(crate) fn sweep_patched_at(dir: &Path, now: SystemTime) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let ours = name
            .to_str()
            .and_then(|n| n.strip_suffix(".tmp"))
            .is_some_and(patched_file_name);
        if !ours {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > TMP_LEFTOVER_AGE);
        if meta.is_file() && old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}
