//! Workspace bundles (`.aemuworkspace`): one zip holding a workspace's
//! files under the names its folder uses. Export only: the importer is
//! `import.rs`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::import::{ImportCaps, MAX_IMPORT_ENTRIES};
use super::model::*;
use super::parts::{CAPTURE_EXT, CAPTURES_DIR, TRAFFIC_DIR, TRAFFIC_EXT, size_text, turn};
use super::store::*;
use crate::Rule;
use crate::assessment::ASSESSMENT_FILE;
use crate::lab::LAB_FILE;
use crate::secrets::rule_ids_in;

/// What an export would hold, for the export dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPreview {
    /// Each traffic part: its name, size in bytes and flow count.
    pub traffic: Vec<(String, u64, u64)>,
    /// Each capture: its name, the file it came from and its size.
    pub captures: Vec<(String, String, u64)>,
    pub notes_bytes: usize,
    /// The secret rules the notes match (their ids, never the text).
    pub notes_secret_kinds: Vec<&'static str>,
    pub rules: usize,
    /// Rules that look like they hold secrets (left out by default).
    pub secret_rules: usize,
    pub has_certificate: bool,
    /// The start snapshot's name and size: never exported.
    pub snapshot: Option<(String, u64)>,
    /// Parts larger than an import accepts (`ImportCaps`): exporting one
    /// is refused, naming it.
    pub over_import_caps: Vec<String>,
    /// The Intercept pause condition looks like it holds a secret, so it
    /// is left out (blanked) unless the secret rules are included.
    pub secret_pause_condition: bool,
    /// Suppressions recorded (M7 F10).
    pub suppressions: usize,
    /// Of them, those that look like they hold a secret (left out unless
    /// `ExportOptions::secret_suppressions`).
    pub secret_suppressions: usize,
    /// The apps with workbench notes on this computer that an export may
    /// take, each chosen on its own (M7 D13.1, fix round 1): the most
    /// recently changed, at most [`MAX_BUNDLE_ANNOTATIONS`] and at most as
    /// many as entries are left under the import's entry cap with every
    /// part of the workspace in.
    pub annotation_apps: Vec<AnnotationApp>,
    /// Apps with notes past those caps, not offered.
    pub annotation_apps_left_out: usize,
}

/// One app's workbench notes as the export dialog lists them.
#[derive(Clone, PartialEq, Eq)]
pub struct AnnotationApp {
    pub sha256: String,
    /// The app as the workbench named it (plain; blank when unknown).
    pub app: String,
    pub renames: usize,
    pub comments: usize,
    pub bookmarks: usize,
    /// Comments, labels and names a secret rule matches (they go as
    /// written when the app is chosen).
    pub secret_looking: usize,
}

impl std::fmt::Debug for AnnotationApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AnnotationApp(app: {} bytes, {} renames, {} comments, {} bookmarks, {} secret-looking)",
            self.app.len(),
            self.renames,
            self.comments,
            self.bookmarks,
            self.secret_looking
        )
    }
}

/// What to export.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportOptions {
    pub traffic: Vec<String>,
    pub captures: Vec<String>,
    pub notes: bool,
    pub secret_rules: bool,
    /// Include the suppressions that look like they hold a secret (their
    /// own tick, off by default; never implied by `secret_rules`).
    pub secret_suppressions: bool,
    /// The apps (by base.apk's SHA-256) whose workbench notes go in, as
    /// `annotations/a-<sha256>.json` (M7 D13.1: none by default; each one
    /// chosen in the dialog).
    pub annotations: Vec<String>,
}

/// Entries a bundle holds besides its parts and notes, at most: the
/// manifest, scripts, notes, certificate, suppressions and lab.
const SMALL_ENTRIES: usize = 6;

/// How many apps' notes fit in a bundle with `parts` parts: at most
/// [`MAX_BUNDLE_ANNOTATIONS`], and never past the import's entry cap.
fn annotation_room(parts: usize) -> usize {
    MAX_IMPORT_ENTRIES
        .saturating_sub(SMALL_ENTRIES.saturating_add(parts))
        .min(MAX_BUNDLE_ANNOTATIONS)
}

/// The folder of a bundle that holds workbench notes.
pub const ANNOTATIONS_DIR: &str = "annotations";
/// APKs whose notes one bundle holds at most (a bundle holds at most
/// `MAX_IMPORT_ENTRIES` entries in all).
pub const MAX_BUNDLE_ANNOTATIONS: usize = 64;

/// A bundle entry's name for APK `sha256`'s notes.
pub(super) fn annotation_entry(sha256: &str) -> String {
    format!("{ANNOTATIONS_DIR}/a-{sha256}.json")
}

/// Bytes between two `progress` calls.
const PROGRESS_EVERY: u64 = 64 << 20;
/// The copy buffer for a part.
const CHUNK: usize = 64 * 1024;
const PART_UNREADABLE: &str = "could not be read; it may have been removed meanwhile";

/// Whether a secret rule matches anywhere in `text` (the whole text, not
/// only the first 4 KiB `has_secret` reads).
fn looks_secret(text: &str) -> bool {
    !rule_ids_in(text).is_empty()
}

/// A Match & Replace rule whose name, find, replace or scope looks like it
/// holds a secret.
fn rule_looks_secret(r: &Rule) -> bool {
    [&r.name, &r.find, &r.replace, &r.scope]
        .into_iter()
        .any(|t| looks_secret(t))
}

/// What an export of workspace `id` would hold, for the export dialog. The
/// notes are named by the secret kinds they match, never quoted. The start
/// snapshot (looked up under `avd_home`; size 0 when it is gone) is named
/// only to say it is not exported.
pub fn export_preview(
    store: &WorkspaceStore,
    id: &WorkspaceId,
    avd_home: &Path,
) -> Result<ExportPreview, WorkspaceError> {
    let m = store.load(id)?;
    let scripts = store.scripts(id)?;
    let notes = store.notes(id)?;
    let folder = store.folder(id)?;
    let assessment = read_assessment(&folder)?;
    // The lab's notes (M7 F18) go with the notes tick: counted and checked
    // with them.
    let lab_notes: Vec<String> = read_lab(&folder)?
        .map(|lab| {
            lab.progress
                .challenges
                .into_iter()
                .map(|p| p.notes)
                .filter(|n| !n.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let has_certificate =
        std::fs::symlink_metadata(folder.join(IDENTITY_FILE)).is_ok_and(|meta| meta.is_file());
    let caps = ImportCaps::default();
    let on_disk = |sub: &str, name: &str, ext: &str| {
        std::fs::symlink_metadata(folder.join(sub).join(format!("{name}.{ext}")))
            .map_or(0, |meta| meta.len())
    };
    let over_import_caps = m
        .traffic
        .iter()
        .filter(|t| on_disk(TRAFFIC_DIR, &t.name, TRAFFIC_EXT) > caps.traffic)
        .map(|t| t.name.clone())
        .chain(
            m.captures
                .iter()
                .filter(|c| on_disk(CAPTURES_DIR, &c.name, CAPTURE_EXT) > caps.capture)
                .map(|c| c.name.clone()),
        )
        .collect();
    let mut notes_secret_kinds = Vec::new();
    for text in std::iter::once(&notes).chain(&lab_notes) {
        for kind in rule_ids_in(text) {
            if !notes_secret_kinds.contains(&kind) {
                notes_secret_kinds.push(kind);
            }
        }
    }
    let notes_bytes = lab_notes
        .iter()
        .map(String::len)
        .fold(notes.len(), usize::saturating_add);
    // The workbench notes an export may take, app by app (each read with
    // its checks; one that can't be read isn't offered), only as many as
    // fit with every part in.
    let notes_store = store.annotations();
    let room = annotation_room(m.traffic.len().saturating_add(m.captures.len()));
    let (apps, past) = notes_store.list(room);
    let annotation_apps_left_out = past;
    let annotation_apps: Vec<AnnotationApp> = apps
        .into_iter()
        .filter_map(|sha| {
            let a = notes_store.load(&sha).ok()?;
            let (user, mapped) = a.rename_counts();
            Some(AnnotationApp {
                app: crate::annotations::app_label(&a.app),
                renames: user.saturating_add(mapped),
                comments: a.comments.len(),
                bookmarks: a.bookmarks.len(),
                secret_looking: a.secret_looking(),
                sha256: sha,
            })
        })
        .collect();
    let snapshot = m.start_snapshot.clone().map(|name| {
        let size = m
            .device
            .as_ref()
            .and_then(|d| {
                aemu_avd::list_avds(avd_home)
                    .into_iter()
                    .find(|a| a.id == d.avd_id)
            })
            .and_then(|avd| {
                aemu_avd::list_snapshots(&avd)
                    .into_iter()
                    .find(|s| s.name == name)
            })
            .map_or(0, |s| s.size);
        (name, size)
    });
    Ok(ExportPreview {
        traffic: m
            .traffic
            .iter()
            .map(|t| (t.name.clone(), t.bytes, t.flows))
            .collect(),
        captures: m
            .captures
            .iter()
            .map(|c| (c.name.clone(), c.from.clone(), c.size))
            .collect(),
        notes_bytes,
        notes_secret_kinds,
        rules: scripts.rules.len(),
        secret_rules: scripts
            .rules
            .iter()
            .filter(|r| rule_looks_secret(r))
            .count(),
        has_certificate,
        snapshot,
        over_import_caps,
        secret_pause_condition: looks_secret(&scripts.intercept.pause_when),
        suppressions: assessment.suppressions.len(),
        secret_suppressions: assessment
            .suppressions
            .iter()
            .filter(|s| s.looks_secret())
            .count(),
        annotation_apps,
        annotation_apps_left_out,
    })
}

/// Exports workspace `id` to `dest`, a new `.aemuworkspace` file (an
/// existing file or link there is refused, never overwritten), and returns
/// its size. Entries, in order: `workspace.json` (listing only the parts
/// exported, `origin: Local`, no removed-capture names: those name this
/// computer's captures), `scripts.json` (without the rules, and the
/// Intercept pause condition, that look like they hold secrets unless
/// `opts.secret_rules`), `notes.md` (with `opts.notes`), `identity.pem`
/// (the workspace's public certificate; the certificate store and the key
/// store are never opened), `assessment.json` (the suppressions, without
/// those that look like they hold secrets unless `opts.secret_suppressions`; no
/// entry when none is left), `lab.json` (the lab pack and its progress, M7
/// F18 D18.3, when a lab is loaded; the per-challenge notes only with
/// `opts.notes`), the workbench notes of the apps in
/// `opts.annotations` as `annotations/a-<sha256>.json` (each as this
/// computer's store holds it; an app without notes here, or more apps than
/// fit under the import's entry cap, is refused), then the chosen traffic
/// parts (stored
/// unchanged) and captures (deflated). `progress(done, total)` is called
/// every 64 MiB and at the end.
///
/// The workspace's turn is held only to read the manifest and the small
/// files and to open the parts; the zip is written after, into an
/// owner-only temporary file beside `dest`, which is removed on any error
/// and put in place (never over an existing file) when complete.
pub fn export_workspace(
    store: &WorkspaceStore,
    id: &WorkspaceId,
    opts: &ExportOptions,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
) -> Result<u64, WorkspaceError> {
    export_with(
        store,
        id,
        opts,
        dest,
        progress,
        PROGRESS_EVERY,
        &ImportCaps::default(),
    )
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn dest_taken() -> WorkspaceError {
    WorkspaceError::Refused("A file with that name already exists; choose another name".into())
}

/// A part opened under the turn and written after it.
struct OpenPart {
    entry: String,
    name: String,
    file: std::fs::File,
    len: u64,
    stored: bool,
}

/// Everything an export writes, read under the workspace's turn.
struct Snapshot {
    manifest: Vec<u8>,
    scripts: Vec<u8>,
    notes: Option<Vec<u8>>,
    pem: Option<Vec<u8>>,
    /// `assessment.json`, when it holds a suppression to export.
    assessment: Option<Vec<u8>>,
    /// `lab.json`, when a lab is loaded.
    lab: Option<Vec<u8>>,
    /// The workbench notes: each entry's name and bytes (M7 D13.1).
    annotations: Vec<(String, Vec<u8>)>,
    parts: Vec<OpenPart>,
}

fn snapshot(
    store: &WorkspaceStore,
    id: &WorkspaceId,
    opts: &ExportOptions,
    caps: &ImportCaps,
) -> Result<Snapshot, WorkspaceError> {
    let _turn = turn(store, id)?;
    let folder = store.folder(id)?;
    let mut m = store.load(id)?;
    let not_listed =
        |name: &str| WorkspaceError::Refused(format!("{} is not in this workspace", display(name)));
    if let Some(name) = opts
        .traffic
        .iter()
        .find(|n| !m.traffic.iter().any(|t| &t.name == *n))
    {
        return Err(not_listed(name));
    }
    if let Some(name) = opts
        .captures
        .iter()
        .find(|n| !m.captures.iter().any(|c| &c.name == *n))
    {
        return Err(not_listed(name));
    }
    m.traffic.retain(|t| opts.traffic.contains(&t.name));
    m.captures.retain(|c| opts.captures.contains(&c.name));
    m.removed_captures.clear();
    m.origin = WorkspaceOrigin::Local;
    let manifest = m.to_json()?;

    let mut scripts = store.scripts(id)?;
    if !opts.secret_rules {
        scripts.rules.retain(|r| !rule_looks_secret(r));
        if looks_secret(&scripts.intercept.pause_when) {
            scripts.intercept.pause_when.clear();
        }
    }
    let scripts = scripts.to_json()?;
    if !opts.secret_rules && looks_secret(&String::from_utf8_lossy(&scripts)) {
        return Err(WorkspaceError::LooksSecret);
    }

    let notes = match opts.notes {
        true => Some(store.notes(id)?.into_bytes()),
        false => None,
    };
    // Suppressions (M7 F10): those that look like they hold a secret only
    // with their own tick (`secret_suppressions`), never with the rules'.
    let mut kept = read_assessment(&folder)?;
    if !opts.secret_suppressions {
        kept.suppressions.retain(|s| !s.looks_secret());
    }
    let assessment = match kept.suppressions.is_empty() {
        true => None,
        false => Some(kept.to_json()?),
    };
    if let Some(bytes) = &assessment
        && bytes.len() as u64 > caps.assessment
    {
        return Err(WorkspaceError::Refused(
            "The suppressions are larger than an import accepts".into(),
        ));
    }
    // The lab (M7 F18): the pack and the progress; the user's notes on each
    // challenge go with the notes tick.
    let lab = match read_lab(&folder)? {
        Some(mut lab) => {
            if !opts.notes {
                for p in &mut lab.progress.challenges {
                    p.notes.clear();
                }
            }
            Some(lab.to_json()?)
        }
        None => None,
    };
    if let Some(bytes) = &lab
        && bytes.len() as u64 > caps.lab
    {
        return Err(WorkspaceError::Refused(
            "The lab is larger than an import accepts".into(),
        ));
    }
    // Workbench notes (M7 D13.1), only the apps chosen: each file read
    // with its checks and written in our own form. One that is gone, can't
    // be read or is too large is refused, never left out silently; so is
    // a choice that would take the bundle past the import's entry cap.
    let mut chosen: Vec<&String> = Vec::new();
    for sha in &opts.annotations {
        if !chosen.contains(&sha) {
            chosen.push(sha);
        }
    }
    if chosen.len() > annotation_room(m.traffic.len().saturating_add(m.captures.len())) {
        return Err(WorkspaceError::Refused(format!(
            "An import takes at most {MAX_IMPORT_ENTRIES} entries; choose fewer apps' workbench notes"
        )));
    }
    let notes_gone = || {
        WorkspaceError::Refused(
            "The workbench notes of an app you chose are gone or can't be read".into(),
        )
    };
    let notes_store = store.annotations();
    let mut annotations = Vec::with_capacity(chosen.len());
    for sha in chosen {
        let a = notes_store.load(sha).map_err(|_| notes_gone())?;
        if a.is_empty() {
            return Err(notes_gone());
        }
        let json = a.to_json().map_err(|_| notes_gone())?;
        if json.len() as u64 > caps.annotation {
            return Err(notes_gone());
        }
        annotations.push((annotation_entry(sha), json));
    }
    let pem = read_capped(&folder.join(IDENTITY_FILE), MAX_PEM_BYTES, "certificate")?;
    if let Some(pem) = &pem {
        // Only ever a public certificate.
        let text = String::from_utf8_lossy(pem);
        if !text.starts_with("-----BEGIN CERTIFICATE-----") || text.contains("PRIVATE KEY") {
            return Err(WorkspaceError::Damaged(
                "the certificate is not a public certificate".into(),
            ));
        }
    }

    let traffic = m
        .traffic
        .iter()
        .map(|t| (&t.name, TRAFFIC_DIR, TRAFFIC_EXT, true, caps.traffic));
    let captures = m
        .captures
        .iter()
        .map(|c| (&c.name, CAPTURES_DIR, CAPTURE_EXT, false, caps.capture));
    // Only what an import takes: the small files, then each part.
    let mut total = [&manifest, &scripts]
        .into_iter()
        .chain(notes.as_ref())
        .chain(pem.as_ref())
        .chain(assessment.as_ref())
        .chain(lab.as_ref())
        .chain(annotations.iter().map(|(_, b)| b))
        .map(|b| b.len() as u64)
        .fold(0u64, u64::saturating_add);
    let mut parts = Vec::new();
    for (name, sub, ext, stored, cap) in traffic.chain(captures) {
        let failed = || WorkspaceError::Refused(format!("{name} {PART_UNREADABLE}"));
        let file =
            open_plain(&folder.join(sub).join(format!("{name}.{ext}"))).map_err(|_| failed())?;
        let len = file.metadata().map_err(|_| failed())?.len();
        if len > cap {
            return Err(WorkspaceError::Refused(format!(
                "{name} is larger than an import accepts ({}); leave it out of the export",
                size_text(cap)
            )));
        }
        total = total.saturating_add(len);
        if total > caps.total {
            return Err(WorkspaceError::Refused(format!(
                "The export would be larger than an import accepts ({}); leave some parts out",
                size_text(caps.total)
            )));
        }
        parts.push(OpenPart {
            entry: format!("{sub}/{name}.{ext}"),
            name: name.clone(),
            file,
            len,
            stored,
        });
    }
    Ok(Snapshot {
        manifest,
        scripts,
        notes,
        pem,
        assessment,
        lab,
        annotations,
        parts,
    })
}

/// Counts the bytes written and calls `f` every `every` bytes.
struct Progress<'a> {
    done: u64,
    total: u64,
    every: u64,
    next: u64,
    /// The `done` last reported.
    last: Option<u64>,
    f: &'a dyn Fn(u64, u64),
}

impl Progress<'_> {
    fn add(&mut self, n: u64) {
        self.done = self.done.saturating_add(n).min(self.total);
        if self.done >= self.next {
            self.report();
            self.next = (self.done / self.every)
                .saturating_add(1)
                .saturating_mul(self.every);
        }
    }

    fn report(&mut self) {
        (self.f)(self.done, self.total);
        self.last = Some(self.done);
    }

    /// Ends on `(total, total)`, also when no step was crossed.
    fn finish(&mut self) {
        self.done = self.total;
        if self.last != Some(self.total) {
            self.report();
        }
    }
}

/// The temporary file: removed on drop unless taken out.
struct Partial(Option<PathBuf>);

impl Drop for Partial {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn zip_err(e: zip::result::ZipError) -> WorkspaceError {
    WorkspaceError::Io(format!("the bundle could not be written ({e})"))
}

/// An unused temporary name beside `dest` (`.<name>.<pid>-<n>.tmp`).
fn temp_beside(dest: &Path) -> Result<PathBuf, WorkspaceError> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = dest
        .file_name()
        .ok_or_else(|| WorkspaceError::Refused("Choose a file name for the export".into()))?;
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(name);
    tmp.push(format!(
        ".{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    Ok(dest.with_file_name(tmp))
}

/// Puts the finished `tmp` at `dest`, never over a file there: a hard link
/// (which fails when `dest` exists); where the volume has no links, a
/// rename after checking `dest` is still free.
fn place(tmp: &Path, dest: &Path) -> Result<(), WorkspaceError> {
    match std::fs::hard_link(tmp, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(dest_taken()),
        Err(_) => {
            if exists(dest) {
                return Err(dest_taken());
            }
            std::fs::rename(tmp, dest).map_err(|e| io(&e))
        }
    }
}

fn export_with(
    store: &WorkspaceStore,
    id: &WorkspaceId,
    opts: &ExportOptions,
    dest: &Path,
    progress: &dyn Fn(u64, u64),
    every: u64,
    caps: &ImportCaps,
) -> Result<u64, WorkspaceError> {
    if exists(dest) {
        return Err(dest_taken());
    }
    let tmp = temp_beside(dest)?;
    let snap = snapshot(store, id, opts, caps)?;

    let small: Vec<(&str, Option<&Vec<u8>>)> = [
        (MANIFEST_FILE, Some(&snap.manifest)),
        (SCRIPTS_FILE, Some(&snap.scripts)),
        (NOTES_FILE, snap.notes.as_ref()),
        (IDENTITY_FILE, snap.pem.as_ref()),
        (ASSESSMENT_FILE, snap.assessment.as_ref()),
        (LAB_FILE, snap.lab.as_ref()),
    ]
    .into_iter()
    .chain(
        snap.annotations
            .iter()
            .map(|(name, bytes)| (name.as_str(), Some(bytes))),
    )
    .collect();
    let total = small
        .iter()
        .filter_map(|(_, b)| b.map(|b| b.len() as u64))
        .chain(snap.parts.iter().map(|p| p.len))
        .fold(0u64, u64::saturating_add);
    let every = every.max(1);
    let mut prog = Progress {
        done: 0,
        total,
        every,
        next: every,
        last: None,
        f: progress,
    };

    let file = aemu_platform::create_private_file(&tmp).map_err(|e| io(&e))?;
    let mut partial = Partial(Some(tmp.clone()));
    let mut zip = zip::ZipWriter::new(std::io::BufWriter::new(file));
    let deflated = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, bytes) in small {
        let Some(bytes) = bytes else { continue };
        zip.start_file(name, deflated).map_err(zip_err)?;
        zip.write_all(bytes).map_err(|e| io(&e))?;
        prog.add(bytes.len() as u64);
    }
    let mut buf = vec![0u8; CHUNK];
    for part in snap.parts {
        let method = match part.stored {
            true => zip::CompressionMethod::Stored,
            false => zip::CompressionMethod::Deflated,
        };
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(method)
            .large_file(true);
        zip.start_file(part.entry.as_str(), options)
            .map_err(zip_err)?;
        let failed = || WorkspaceError::Refused(format!("{} {PART_UNREADABLE}", part.name));
        let mut from = part.file.take(part.len);
        let mut copied = 0u64;
        loop {
            let n = from.read(&mut buf).map_err(|_| failed())?;
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                break;
            };
            zip.write_all(chunk).map_err(|e| io(&e))?;
            copied = copied.saturating_add(n as u64);
            prog.add(n as u64);
        }
        if copied != part.len {
            return Err(failed());
        }
    }
    let out = zip.finish().map_err(zip_err)?;
    let file = out.into_inner().map_err(|e| io(e.error()))?;
    file.sync_all().map_err(|e| io(&e))?;
    let bytes = file.metadata().map_err(|e| io(&e))?.len();
    drop(file);
    prog.finish();
    place(&tmp, dest)?;
    partial.0 = None;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::workspace::WorkspaceCommand;
    use crate::{MatchMode, Rule, RuleSide, RuleTarget};
    use aemu_platform::AppPaths;
    use base64::Engine;
    use std::io::Read;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use time::OffsetDateTime;

    const AWS: &str = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
    const BEARER: &str = "Authorization: Bearer abcdef0123456789"; // secret-scan:allow

    struct Fx {
        dir: tempfile::TempDir,
        paths: AppPaths,
        store: WorkspaceStore,
        id: WorkspaceId,
    }

    fn rule(name: &str, find: &str, replace: &str, scope: &str) -> Rule {
        Rule {
            name: name.into(),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Literal,
            find: find.into(),
            replace: replace.into(),
            scope: scope.into(),
        }
    }

    fn init(identity: Option<(IdentityRef, String)>) -> NewWorkspace {
        NewWorkspace {
            device: None,
            start_snapshot: None,
            identity,
            ca_installed: false,
            proxy: WorkspaceProxy {
                on: false,
                upstream: None,
                accept_invalid_upstream: false,
                block_quic: true,
            },
            scripts: WorkspaceScripts {
                rules: vec![
                    rule("plain", "a", "b", ""),
                    rule("inject", "User-Agent: x", BEARER, ""),
                    rule("aws", AWS, "x", ""),
                    rule("scoped", "c", "d", "host:example.com"),
                ],
                intercept: crate::InterceptSettings::default(),
                frida: Vec::new(),
            },
        }
    }

    fn fx_with(identity: Option<(IdentityRef, String)>, dir: tempfile::TempDir) -> Fx {
        let paths = AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let store = WorkspaceStore::new(&paths);
        let m = store.create("Assessment", init(identity)).unwrap();
        Fx {
            dir,
            paths,
            store,
            id: m.id,
        }
    }

    fn fx() -> Fx {
        fx_with(None, tempfile::tempdir().unwrap())
    }

    impl Fx {
        fn folder(&self) -> PathBuf {
            self.store.dir_of(&self.id)
        }

        fn dest(&self) -> PathBuf {
            self.dir.path().join("out.aemuworkspace")
        }

        fn add_traffic(&self, name: &str, bytes: &[u8]) {
            let dir = self.folder().join("traffic");
            aemu_platform::ensure_private_dir(&dir).unwrap();
            std::fs::write(dir.join(format!("{name}.aemutraffic")), bytes).unwrap();
            let mut m = self.store.load(&self.id).unwrap();
            m.traffic.push(TrafficPart {
                name: name.into(),
                saved: OffsetDateTime::now_utc(),
                flows: 3,
                traces: Vec::new(),
                bytes: bytes.len() as u64,
            });
            self.store.save_manifest(&m).unwrap();
        }

        fn add_capture(&self, name: &str, from: &str, bytes: &[u8]) {
            let dir = self.folder().join("captures");
            aemu_platform::ensure_private_dir(&dir).unwrap();
            std::fs::write(dir.join(format!("{name}.pcap")), bytes).unwrap();
            let mut m = self.store.load(&self.id).unwrap();
            m.captures.push(CapturePart {
                name: name.into(),
                from: from.into(),
                size: bytes.len() as u64,
                added: OffsetDateTime::now_utc(),
            });
            m.removed_captures.push("old-capture.pcap".into());
            self.store.save_manifest(&m).unwrap();
        }

        fn export(&self, opts: &ExportOptions) -> Result<u64, WorkspaceError> {
            export_workspace(&self.store, &self.id, opts, &self.dest(), &|_, _| {})
        }

        /// Every file in the output's folder.
        fn out_files(&self) -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(self.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n != "data")
                .collect();
            v.sort();
            v
        }
    }

    fn full() -> ExportOptions {
        ExportOptions {
            traffic: vec!["t-one".into(), "t-two".into()],
            captures: vec!["c-one".into()],
            notes: true,
            secret_rules: false,
            secret_suppressions: false,
            annotations: vec![],
        }
    }

    fn with_parts(f: &Fx) {
        f.add_traffic("t-one", b"PK traffic one");
        f.add_traffic("t-two", &vec![7u8; 5000]);
        f.add_capture("c-one", "emulator-5554.pcap", &vec![1u8; 3000]);
        f.store.set_notes(&f.id, "Login flow checked.").unwrap();
    }

    /// Each entry: name, method, contents.
    fn entries(path: &Path) -> Vec<(String, zip::CompressionMethod, Vec<u8>)> {
        let mut zip = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
        (0..zip.len())
            .map(|i| {
                let mut e = zip.by_index(i).unwrap();
                let mut bytes = Vec::new();
                e.read_to_end(&mut bytes).unwrap();
                (e.name().unwrap().into_owned(), e.compression(), bytes)
            })
            .collect()
    }

    fn entry(path: &Path, name: &str) -> Vec<u8> {
        entries(path)
            .into_iter()
            .find(|e| e.0 == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .2
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn export_has_only_allowed_names_in_order() {
        let f = fx();
        with_parts(&f);
        let bytes = f.export(&full()).unwrap();
        let dest = f.dest();
        assert_eq!(std::fs::metadata(&dest).unwrap().len(), bytes);
        let names: Vec<String> = entries(&dest).into_iter().map(|e| e.0).collect();
        assert_eq!(
            names,
            [
                "workspace.json",
                "scripts.json",
                "notes.md",
                "traffic/t-one.aemutraffic",
                "traffic/t-two.aemutraffic",
                "captures/c-one.pcap",
            ]
        );
        let m = WorkspaceManifest::from_json(&entry(&dest, "workspace.json")).unwrap();
        assert_eq!(m.origin, WorkspaceOrigin::Local);
        assert_eq!(m.id, f.id);
        assert!(
            m.removed_captures.is_empty(),
            "local capture names stay home"
        );
        assert_eq!(entry(&dest, "notes.md"), b"Login flow checked.");
        assert_eq!(entry(&dest, "captures/c-one.pcap"), vec![1u8; 3000]);
        // Only the export is left: no temporary file beside it.
        assert_eq!(f.out_files(), ["out.aemuworkspace"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Without notes, no notes entry.
        std::fs::remove_file(&dest).unwrap();
        f.export(&ExportOptions::default()).unwrap();
        let names: Vec<String> = entries(&dest).into_iter().map(|e| e.0).collect();
        assert_eq!(names, ["workspace.json", "scripts.json"]);
    }

    #[test]
    fn export_never_contains_the_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Arc::new(aemu_platform::MemoryKeyStore::new());
        let mut certs =
            aemu_certs::CertStore::open(&dir.path().join("certs-store"), keys.clone()).unwrap();
        let ident = certs.create("Lab CA").unwrap();
        let identity = identity_of(&certs, &ident.to_string()).unwrap();
        assert!(identity.is_some());
        let key = aemu_platform::KeyStore::get(keys.as_ref(), &format!("ca-{ident}"))
            .unwrap()
            .unwrap()
            .expose()
            .to_vec();
        assert!(key.len() > 32);
        let f = fx_with(identity, dir);
        with_parts(&f);
        let mut opts = full();
        opts.secret_rules = true;
        f.export(&opts).unwrap();
        let dest = f.dest();
        let pem_entry = entry(&dest, "identity.pem");
        assert!(pem_entry.starts_with(b"-----BEGIN CERTIFICATE-----"));
        let b64 = base64::engine::general_purpose::STANDARD.encode(&key);
        let lines: Vec<&[u8]> = b64.as_bytes().chunks(64).collect();
        let whole = std::fs::read(&dest).unwrap();
        let mut hays = vec![whole];
        hays.extend(entries(&dest).into_iter().map(|e| e.2));
        for hay in &hays {
            assert!(!contains(hay, &key), "key DER found");
            assert!(!contains(hay, b64.as_bytes()), "key base64 found");
            for line in &lines {
                // The last PEM line can be short; a few bytes may occur by
                // chance, so only full lines are searched.
                if line.len() == 64 {
                    assert!(!contains(hay, line), "a key PEM line found");
                }
            }
            assert!(!contains(hay, b"PRIVATE KEY"));
        }
    }

    #[test]
    fn identity_pem_with_a_key_is_refused() {
        let f = fx();
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\
                   -----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"; // secret-scan:allow
        std::fs::write(f.folder().join("identity.pem"), pem).unwrap();
        assert!(f.export(&full_without_parts()).is_err());
        assert_eq!(f.out_files(), Vec::<String>::new());
    }

    fn full_without_parts() -> ExportOptions {
        ExportOptions {
            notes: true,
            ..ExportOptions::default()
        }
    }

    fn rule_names(scripts: &[u8]) -> Vec<String> {
        WorkspaceScripts::from_json(scripts)
            .unwrap()
            .rules
            .into_iter()
            .map(|r| r.name)
            .collect()
    }

    #[test]
    fn secret_rules_left_out_by_default() {
        let f = fx();
        f.export(&full_without_parts()).unwrap();
        let scripts = entry(&f.dest(), "scripts.json");
        assert_eq!(rule_names(&scripts), ["plain", "scoped"]);
        // A rule whose name or scope looks secret is left out too.
        let mut s = f.store.scripts(&f.id).unwrap();
        s.rules = vec![
            rule("plain", "a", "b", ""),
            rule(AWS, "a", "b", ""),
            rule("scope", "a", "b", &format!("host:{AWS}.example")),
        ];
        f.store.set_scripts(&f.id, &s).unwrap();
        std::fs::remove_file(f.dest()).unwrap();
        f.export(&full_without_parts()).unwrap();
        assert_eq!(rule_names(&entry(&f.dest(), "scripts.json")), ["plain"]);
    }

    #[test]
    fn secret_rules_included_when_ticked() {
        let f = fx();
        let mut opts = full_without_parts();
        opts.secret_rules = true;
        f.export(&opts).unwrap();
        let scripts = entry(&f.dest(), "scripts.json");
        assert_eq!(rule_names(&scripts), ["plain", "inject", "aws", "scoped"]);
    }

    /// T21 fix I1: one plain and one secret-looking suppression.
    fn with_suppressions(f: &Fx) {
        use crate::assessment::SuppressKey;
        f.store
            .suppress(&f.id, SuppressKey::note("com.a", "plain"), "fine")
            .unwrap();
        f.store
            .suppress(
                &f.id,
                SuppressKey::note("com.a", "secret"),
                &format!("test key {AWS}"),
            )
            .unwrap();
    }

    fn exported_reasons(f: &Fx) -> Vec<String> {
        let bytes = entry(&f.dest(), crate::assessment::ASSESSMENT_FILE);
        crate::assessment::Assessment::from_json(&bytes)
            .unwrap()
            .suppressions
            .into_iter()
            .map(|s| s.reason)
            .collect()
    }

    /// Ticking the secret-looking rules doesn't take secret-looking
    /// suppressions along: they have their own tick.
    #[test]
    fn secret_suppressions_left_out_when_only_rules_ticked() {
        let f = fx();
        with_suppressions(&f);
        let mut opts = full_without_parts();
        opts.secret_rules = true;
        f.export(&opts).unwrap();
        assert_eq!(exported_reasons(&f), ["fine"]);
        assert_eq!(
            rule_names(&entry(&f.dest(), "scripts.json")),
            ["plain", "inject", "aws", "scoped"]
        );
    }

    #[test]
    fn secret_suppressions_kept_when_ticked() {
        let f = fx();
        with_suppressions(&f);
        let mut opts = full_without_parts();
        opts.secret_suppressions = true;
        f.export(&opts).unwrap();
        assert_eq!(exported_reasons(&f), ["fine", &format!("test key {AWS}")]);
        // Its own tick only: the secret-looking rules stay out.
        assert_eq!(
            rule_names(&entry(&f.dest(), "scripts.json")),
            ["plain", "scoped"]
        );
        assert!(
            !ExportOptions::default().secret_suppressions,
            "off by default"
        );
    }

    const APK_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const APK_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    /// Workbench notes for two APKs, one with a secret-looking comment.
    fn with_annotations(f: &Fx) -> crate::AnnotationStore {
        use crate::annotations::RenameTarget;
        use aemu_apk::NoteTarget;
        let notes = crate::AnnotationStore::new(f.paths.annotations.clone());
        notes
            .change(APK_A, |a| {
                a.rename(&RenameTarget::Class("La/b;".into()), Some("Login"))
            })
            .unwrap();
        notes
            .change(APK_B, |a| {
                a.comment(
                    NoteTarget::Class("La/c;".into()),
                    Some(&format!("key {AWS}")),
                )
            })
            .unwrap();
        notes
    }

    /// M7 T24 (D13.1) with the fix round 1 ruling: the workbench notes
    /// are chosen app by app, none by default; only the apps chosen go in,
    /// each as `annotations/a-<sha>.json`.
    #[test]
    fn export_tick_off_by_default_adds_annotations_folder() {
        let f = fx();
        let notes = with_annotations(&f);
        assert!(ExportOptions::default().annotations.is_empty());
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        let mut listed: Vec<(&str, usize, usize, usize)> = p
            .annotation_apps
            .iter()
            .map(|a| (a.sha256.as_str(), a.renames, a.comments, a.secret_looking))
            .collect();
        listed.sort_unstable();
        assert_eq!(listed, [(APK_A, 1, 0, 0), (APK_B, 0, 1, 1)]);
        assert_eq!(p.annotation_apps_left_out, 0);
        f.export(&full_without_parts()).unwrap();
        let names: Vec<String> = entries(&f.dest()).into_iter().map(|e| e.0).collect();
        assert!(
            !names.iter().any(|n| n.starts_with("annotations/")),
            "{names:?}"
        );
        std::fs::remove_file(f.dest()).unwrap();
        // Only the app chosen goes.
        let mut opts = full_without_parts();
        opts.annotations = vec![APK_A.into()];
        f.export(&opts).unwrap();
        let names: Vec<String> = entries(&f.dest())
            .into_iter()
            .map(|e| e.0)
            .filter(|n| n.starts_with("annotations/"))
            .collect();
        assert_eq!(names, [format!("annotations/a-{APK_A}.json")]);
        let bytes = entry(&f.dest(), &format!("annotations/a-{APK_A}.json"));
        assert_eq!(
            crate::Annotations::from_json(&bytes).unwrap(),
            notes.load(APK_A).unwrap()
        );
        std::fs::remove_file(f.dest()).unwrap();
        // An app with no notes here is refused, never guessed.
        let mut opts = full_without_parts();
        opts.annotations = vec!["ab".repeat(32)];
        assert!(matches!(f.export(&opts), Err(WorkspaceError::Refused(_))));
        assert!(!f.dest().exists());
    }

    #[test]
    fn annotations_past_the_bundle_cap_are_counted() {
        let f = fx();
        let notes = crate::AnnotationStore::new(f.paths.annotations.clone());
        let mut a = crate::Annotations::default();
        a.rename(
            &crate::annotations::RenameTarget::Class("La/b;".into()),
            Some("X"),
        )
        .unwrap();
        for n in 0..MAX_BUNDLE_ANNOTATIONS + 3 {
            notes.save(&format!("{n:064x}"), &a).unwrap();
        }
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        assert_eq!(p.annotation_apps.len(), MAX_BUNDLE_ANNOTATIONS);
        assert_eq!(p.annotation_apps_left_out, 3);
        let mut opts = full_without_parts();
        opts.annotations = p.annotation_apps.iter().map(|a| a.sha256.clone()).collect();
        f.export(&opts).unwrap();
        let held = entries(&f.dest())
            .into_iter()
            .filter(|e| e.0.starts_with("annotations/"))
            .count();
        assert_eq!(held, MAX_BUNDLE_ANNOTATIONS);
    }

    #[test]
    fn preview_counts_suppressions_and_secret_looking_ones() {
        let f = fx();
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        assert_eq!((p.suppressions, p.secret_suppressions), (0, 0));
        with_suppressions(&f);
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        assert_eq!((p.suppressions, p.secret_suppressions), (2, 1));
    }

    #[test]
    fn secret_pause_condition_left_out_by_default() {
        let f = fx();
        let mut s = f.store.scripts(&f.id).unwrap();
        s.intercept.pause_when = format!("host:{AWS}.example");
        f.store.set_scripts(&f.id, &s).unwrap();
        f.export(&full_without_parts()).unwrap();
        let out = WorkspaceScripts::from_json(&entry(&f.dest(), "scripts.json")).unwrap();
        assert_eq!(out.intercept.pause_when, "");
        std::fs::remove_file(f.dest()).unwrap();
        let mut opts = full_without_parts();
        opts.secret_rules = true;
        f.export(&opts).unwrap();
        let out = WorkspaceScripts::from_json(&entry(&f.dest(), "scripts.json")).unwrap();
        assert_eq!(out.intercept.pause_when, s.intercept.pause_when);
    }

    #[test]
    fn notes_secret_kinds_reported_not_text() {
        let f = fx();
        f.store
            .set_notes(&f.id, &format!("key {AWS}\nagain {AWS}\nsee {BEARER}"))
            .unwrap();
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        let mut kinds = p.notes_secret_kinds.clone();
        kinds.sort_unstable();
        assert_eq!(kinds, ["aws-key", "bearer"]);
        let debug = format!("{p:?}");
        assert!(!debug.contains(AWS) && !debug.contains("abcdef0123456789"));
        assert_eq!(p.rules, 4);
        assert_eq!(p.secret_rules, 2);
        assert!(!p.has_certificate);
        assert!(p.snapshot.is_none());
    }

    #[test]
    fn exported_json_passes_secret_scan() {
        let f = fx();
        with_parts(&f);
        let mut s = f.store.scripts(&f.id).unwrap();
        s.intercept.pause_when = format!("header:{AWS}");
        f.store.set_scripts(&f.id, &s).unwrap();
        f.export(&full()).unwrap();
        for name in ["workspace.json", "scripts.json"] {
            let text = String::from_utf8(entry(&f.dest(), name)).unwrap();
            assert!(
                crate::secrets::rule_ids_in(&text).is_empty(),
                "{name} has a secret"
            );
        }
    }

    #[test]
    fn traffic_entries_are_stored_byte_equal() {
        let f = fx();
        with_parts(&f);
        f.export(&full()).unwrap();
        for (name, method, bytes) in entries(&f.dest()) {
            if let Some(part) = name.strip_prefix("traffic/") {
                assert_eq!(method, zip::CompressionMethod::Stored, "{name}");
                let on_disk = std::fs::read(f.folder().join("traffic").join(part)).unwrap();
                assert_eq!(bytes, on_disk);
            } else {
                assert_eq!(method, zip::CompressionMethod::Deflated, "{name}");
            }
        }
    }

    #[test]
    fn excluded_parts_not_listed_in_manifest() {
        let f = fx();
        with_parts(&f);
        let opts = ExportOptions {
            traffic: vec!["t-two".into()],
            captures: Vec::new(),
            notes: false,
            secret_rules: false,
            secret_suppressions: false,
            annotations: vec![],
        };
        f.export(&opts).unwrap();
        let dest = f.dest();
        let m = WorkspaceManifest::from_json(&entry(&dest, "workspace.json")).unwrap();
        assert_eq!(
            m.traffic
                .iter()
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>(),
            ["t-two"]
        );
        assert!(m.captures.is_empty());
        let names: Vec<String> = entries(&dest).into_iter().map(|e| e.0).collect();
        assert_eq!(
            names,
            [
                "workspace.json",
                "scripts.json",
                "traffic/t-two.aemutraffic"
            ]
        );
        // A part the workspace doesn't list is refused, naming it.
        std::fs::remove_file(&dest).unwrap();
        let opts = ExportOptions {
            traffic: vec!["t-nope".into()],
            ..ExportOptions::default()
        };
        let e = f.export(&opts).unwrap_err();
        assert!(e.to_string().contains("t-nope"), "{e}");
        assert_eq!(f.out_files(), Vec::<String>::new());
    }

    #[test]
    fn existing_dest_is_refused() {
        let f = fx();
        std::fs::write(f.dest(), b"keep me").unwrap();
        assert!(matches!(
            f.export(&full_without_parts()),
            Err(WorkspaceError::Refused(_))
        ));
        assert_eq!(std::fs::read(f.dest()).unwrap(), b"keep me");
        assert_eq!(f.out_files(), ["out.aemuworkspace"]);
        // A link there is refused as well, and its target left alone.
        #[cfg(unix)]
        {
            std::fs::remove_file(f.dest()).unwrap();
            let target = f.dir.path().join("target");
            std::fs::write(&target, b"target").unwrap();
            std::os::unix::fs::symlink(&target, f.dest()).unwrap();
            assert!(f.export(&full_without_parts()).is_err());
            assert_eq!(std::fs::read(&target).unwrap(), b"target");
        }
    }

    #[test]
    fn dest_made_during_export_is_not_overwritten() {
        let f = fx();
        with_parts(&f);
        let dest = f.dest();
        let made = Mutex::new(false);
        let r = export_workspace(&f.store, &f.id, &full(), &dest, &|done, total| {
            let mut m = made.lock().unwrap();
            if done == total && !*m {
                std::fs::write(&dest, b"someone else's").unwrap();
                *m = true;
            }
        });
        assert!(matches!(r, Err(WorkspaceError::Refused(_))), "{r:?}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"someone else's");
        assert_eq!(f.out_files(), ["out.aemuworkspace"]);
    }

    #[test]
    fn partial_export_removed_on_error() {
        let f = fx();
        with_parts(&f);
        // A listed part whose file is gone (removed meanwhile).
        std::fs::remove_file(f.folder().join("captures").join("c-one.pcap")).unwrap();
        let e = f.export(&full()).unwrap_err();
        assert!(e.to_string().contains("c-one"), "{e}");
        assert_eq!(f.out_files(), Vec::<String>::new());
    }

    #[test]
    fn export_does_not_hold_the_turn_while_writing() {
        let f = fx();
        with_parts(&f);
        let busy = Mutex::new(Vec::new());
        export_workspace(&f.store, &f.id, &full(), &f.dest(), &|_, _| {
            busy.lock().unwrap().push(f.store.lock(&f.id).is_err());
        })
        .unwrap();
        let busy = busy.into_inner().unwrap();
        assert!(!busy.is_empty());
        assert!(busy.iter().all(|b| !b), "the turn was held while writing");
    }

    #[test]
    fn preview_names_the_snapshot_and_its_size() {
        let f = fx();
        with_parts(&f);
        let home = &f.paths.avd_home;
        let avd = home.join("research_1.avd");
        std::fs::create_dir_all(avd.join("snapshots").join("clean_start")).unwrap();
        std::fs::write(
            avd.join("snapshots").join("clean_start").join("ram.bin"),
            vec![0u8; 4096],
        )
        .unwrap();
        std::fs::write(home.join("research_1.ini"), "path=ignored\n").unwrap();
        std::fs::write(
            avd.join("config.ini"),
            "avd.ini.displayname=Pixel 8 (Research)\ntarget=android-36\nabi.type=arm64-v8a\n",
        )
        .unwrap();
        let mut m = f.store.load(&f.id).unwrap();
        m.device = Some(DeviceRef {
            avd_id: "research_1".into(),
            display_name: "Pixel 8 (Research)".into(),
            kind: aemu_avd::DeviceKind::Research,
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            profile_id: "pixel_8".into(),
        });
        m.start_snapshot = Some("clean_start".into());
        f.store.save_manifest(&m).unwrap();
        let p = export_preview(&f.store, &f.id, home).unwrap();
        assert_eq!(p.snapshot, Some(("clean_start".into(), 4096)));
        assert_eq!(
            p.traffic,
            [("t-one".into(), 14, 3), ("t-two".into(), 5000, 3)]
        );
        assert_eq!(
            p.captures,
            [("c-one".into(), "emulator-5554.pcap".into(), 3000)]
        );
        assert_eq!(p.notes_bytes, "Login flow checked.".len());
        // The snapshot is never in the export.
        f.export(&full()).unwrap();
        let whole = std::fs::read(f.dest()).unwrap();
        assert!(!contains(&whole, b"ram.bin"));
        assert!(entries(&f.dest()).iter().all(|e| !e.0.contains("snapshot")));
    }

    #[test]
    fn export_refuses_part_over_import_cap_and_preview_marks_it() {
        let f = fx();
        with_parts(&f);
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        assert!(p.over_import_caps.is_empty());
        // A capture one byte over what an import takes (a sparse file).
        let cap = ImportCaps::default().capture;
        std::fs::OpenOptions::new()
            .write(true)
            .open(f.folder().join("captures").join("c-one.pcap"))
            .unwrap()
            .set_len(cap + 1)
            .unwrap();
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        assert_eq!(p.over_import_caps, ["c-one"]);
        let e = f.export(&full()).unwrap_err();
        assert!(e.to_string().contains("c-one"), "{e}");
        assert_eq!(f.out_files(), Vec::<String>::new());
        // Left out, the rest exports.
        let mut opts = full();
        opts.captures.clear();
        f.export(&opts).unwrap();
        // A traffic part over its cap, with small caps.
        std::fs::remove_file(f.dest()).unwrap();
        let caps = ImportCaps {
            traffic: 100,
            ..ImportCaps::default()
        };
        let e =
            export_with(&f.store, &f.id, &opts, &f.dest(), &|_, _| {}, 1024, &caps).unwrap_err();
        assert!(e.to_string().contains("t-two"), "{e}");
        assert_eq!(f.out_files(), Vec::<String>::new());
    }

    #[test]
    fn export_over_the_import_total_is_refused() {
        let f = fx();
        with_parts(&f);
        let caps = ImportCaps {
            total: 9000,
            ..ImportCaps::default()
        };
        let e =
            export_with(&f.store, &f.id, &full(), &f.dest(), &|_, _| {}, 1024, &caps).unwrap_err();
        assert!(matches!(e, WorkspaceError::Refused(_)), "{e:?}");
        assert_eq!(f.out_files(), Vec::<String>::new());
        let opts = ExportOptions {
            traffic: vec!["t-two".into()],
            ..ExportOptions::default()
        };
        export_with(&f.store, &f.id, &opts, &f.dest(), &|_, _| {}, 1024, &caps).unwrap();
    }

    #[test]
    fn preview_says_a_secret_pause_condition_is_blanked() {
        let f = fx();
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        assert!(!p.secret_pause_condition);
        let mut s = f.store.scripts(&f.id).unwrap();
        s.intercept.pause_when = "host:example.com".into();
        f.store.set_scripts(&f.id, &s).unwrap();
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        assert!(!p.secret_pause_condition);
        s.intercept.pause_when = format!("host:{AWS}.example");
        f.store.set_scripts(&f.id, &s).unwrap();
        let p = export_preview(&f.store, &f.id, &f.paths.avd_home).unwrap();
        assert!(p.secret_pause_condition);
        assert!(!format!("{p:?}").contains(AWS));
    }

    #[test]
    fn progress_reaches_total() {
        let f = fx();
        with_parts(&f);
        let calls = Mutex::new(Vec::new());
        export_with(
            &f.store,
            &f.id,
            &full(),
            &f.dest(),
            &|d, t| {
                calls.lock().unwrap().push((d, t));
            },
            1024,
            &ImportCaps::default(),
        )
        .unwrap();
        let calls = calls.into_inner().unwrap();
        assert!(calls.len() >= 3, "a call per step crossed: {calls:?}");
        let total = calls[0].1;
        assert!(total >= 5000 + 3000 + 14);
        assert!(calls.iter().all(|&(d, t)| t == total && d <= total));
        assert!(calls.windows(2).all(|w| w[0].0 <= w[1].0));
        assert_eq!(calls.last(), Some(&(total, total)));
    }

    /// Waits up to 10 s for an event `pick` accepts.
    async fn wait_for<T>(
        events: &std::sync::mpsc::Receiver<crate::Event>,
        mut pick: impl FnMut(crate::Event) -> Option<T>,
    ) -> T {
        for _ in 0..1000 {
            while let Ok(e) = events.try_recv() {
                if let Some(t) = pick(e) {
                    return t;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no such event");
    }

    #[tokio::test]
    async fn export_commands_answer_with_preview_progress_and_saved() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        paths.ensure_dirs().unwrap();
        let (core, events) = crate::test_core(paths);
        let m = core.workspaces.create("Assessment", init(None)).unwrap();
        let id = m.id.to_string();
        crate::workspace::handle(&core, WorkspaceCommand::ExportPreview(id.clone()));
        let preview = wait_for(&events, |e| match e {
            crate::Event::WorkspaceExportPreview { id: i, preview } if i == id => Some(preview),
            _ => None,
        })
        .await;
        assert_eq!((preview.rules, preview.secret_rules), (4, 2));
        let dest = dir.path().join("out.aemuworkspace");
        crate::workspace::handle(
            &core,
            WorkspaceCommand::Export {
                id: id.clone(),
                seq: 7,
                options: ExportOptions::default(),
                dest: dest.clone(),
            },
        );
        let mut progress = Vec::new();
        let (what, path) = wait_for(&events, |e| match e {
            crate::Event::WorkspaceProgress {
                id: i,
                seq,
                done,
                total,
            } if i == id => {
                assert_eq!(seq, 7, "the export's number");
                progress.push((done, total));
                None
            }
            crate::Event::Saved { what, path } => Some((what, path)),
            crate::Event::Error(e) => panic!("{e:?}"),
            _ => None,
        })
        .await;
        assert_eq!(what, "Workspace");
        assert_eq!(path, dest);
        assert!(dest.is_file());
        assert!(progress.last().is_some_and(|(d, t)| d == t));
        // A second export to the same file fails, with its number.
        crate::workspace::handle(
            &core,
            WorkspaceCommand::Export {
                id: id.clone(),
                seq: 8,
                options: ExportOptions::default(),
                dest,
            },
        );
        let (i, seq, e) = wait_for(&events, |e| match e {
            crate::Event::WorkspaceExportFailed { id, seq, error } => Some((id, seq, error)),
            crate::Event::Error(e) => panic!("not a plain error: {e:?}"),
            _ => None,
        })
        .await;
        assert_eq!((i, seq), (id, 8));
        assert_eq!(e.title, "Couldn't export the workspace");
    }

    #[test]
    fn secret_looking_export_says_what_to_do() {
        let e = crate::workspace::export_error(&WorkspaceError::LooksSecret);
        assert_eq!(e.title, crate::EXPORT_FAILED);
        assert!(
            e.next_step
                .contains("Rename the workspace or remove the secret from its rules"),
            "{e:?}"
        );
        let other = crate::workspace::export_error(&WorkspaceError::NotFound);
        assert_eq!(other.next_step, WorkspaceError::NotFound.to_string());
    }

    #[test]
    fn export_command_debug_shows_no_names() {
        let cmd = WorkspaceCommand::Export {
            id: "0123456789abcdef".into(),
            seq: 1,
            options: ExportOptions {
                traffic: vec!["t-bank".into()],
                captures: Vec::new(),
                notes: true,
                secret_rules: false,
                secret_suppressions: false,
                annotations: vec![],
            },
            dest: "/Users/someone/Bank.aemuworkspace".into(),
        };
        let shown = format!("{cmd:?}");
        assert!(
            !shown.contains("Bank") && !shown.contains("t-bank"),
            "{shown}"
        );
    }
}
