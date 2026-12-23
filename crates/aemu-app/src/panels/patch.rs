//! Patching in the workbench (M7 F19, D19.1 and D19.6 to D19.8): "Edit
//! smali…" on a class opens [`PatchPane`] in the Code tab, on the class's
//! whole plain smali as the core prints it (every method, real names, no
//! comments, no annotations: `PatchCommand::Source`). Build shows the
//! assembler's errors with their lines, or the diff and the summary;
//! "Create patched APK…" writes the signed copy after its confirm (and,
//! the first time, the confirm that makes the local signing key); "Open
//! patched APK" opens the result in a new workbench window, so a second
//! patch is a second, reviewable diff.
//!
//! [`PatchShared`] is the part every workbench window shows the same: the
//! "Patched APKs" list (the folder's total size, Reveal, Save a copy…,
//! Install… and Delete…, which asks with the file's name), the install
//! flow (a running device, its confirm, the tick an older build needs) and
//! the signing key (Replace signing key…, Export signing certificate…). The
//! core answers these with request 0, so one such step runs at a time.
//!
//! Every text from the app or the device goes through `clean`, a disabled
//! control says why as small text, and `Debug` shows lengths only.

use super::app_report::clean;
use super::compare::unified_text;
use super::editor::TextEditor;
use super::highlight::Lang;
use super::menu::small_note;
use crate::model::format_bytes;
use crate::theme::palette_of;
use aemu_core::{
    BuildPreview, CREATE_KEY_CONFIRM, DiffOp, EDIT_CAP, EditSource, Highlighter, InstallFacts,
    NEEDS_ANDROID_7, NO_KEY, OLDER_TICK, OffsetDateTime, PatchCommand, PatchUpdate,
    REPLACE_KEY_CONFIRM, SmaliError, UserError, WorkbenchId, WriteError, api_supported,
    create_confirm, patched_name,
};
use egui::{Button, Id, Label, RichText, ScrollArea, Ui};
use std::fmt;
use std::path::{Path, PathBuf};

/// The class menu's item.
pub const EDIT_SMALI: &str = "Edit smali…";
/// Said above the editor: what the text leaves out and what is kept.
pub const ANNOTATIONS_NOTE: &str = "Annotations and comments aren't shown. The class keeps its \
     annotations, and so does each member you keep; members you add get none, and those of \
     members you remove are dropped (the summary lists them).";
/// Said above Build: what happens to the debug info (D19.3).
pub const DEBUG_INFO_NOTE: &str = "Unchanged methods keep their debug info as it is. A method you \
     change keeps its line numbers and parameter names, but not its local-variable names.";
/// Why Create is off before a build.
pub const BUILD_FIRST_REASON: &str = "Build the class first";
/// Why Create is off after a build with errors.
pub const FIX_ERRORS: &str = "Fix the errors and build again";
/// Why Create is off once the text changed after the build.
pub const BUILD_AGAIN: &str = "The text changed since the last build: build again";
/// Why Create is off while a build runs.
pub const BUILDING: &str = "Building…";
/// Why Create is off while one is written.
pub const CREATING: &str = "Writing the patched APK…";
/// Why Build is off while the class loads.
pub const LOADING: &str = "Reading the class…";
/// Why Build is off when the build is current.
pub const BUILT_ALREADY: &str = "Built: change the text to build again";
/// Said under a failed build: the DEX writer's limits (T34).
pub const WRITER_LIMITS: &str = "The DEX writer refuses a method with more than 255 parameters, \
     more than 65 536 call sites or more than 65 535 method handles in the DEX, and more than \
     65 535 types, fields or methods after the edit. Nothing was changed.";
/// Said after a patched APK is written.
pub const ONE_CLASS_NOTE: &str = "A patched APK holds one edited class over the original. To \
     change another class too, open the patched APK and edit it there.";
/// Said when the class's text is past the editor's cap.
pub const TOO_LARGE: &str = "This class's smali is over 4 MiB, which the editor and the \
     assembler don't take.";
/// Why "Install" is off with no device to choose.
pub const NO_RUNNING_DEVICE: &str = "Start a device to install on it";
/// Why a step of the shared part is off while another runs.
pub const ONE_AT_A_TIME: &str = "Waiting for the step that runs";
/// Why "Install" is off until a device is chosen.
pub const CHOOSE_DEVICE: &str = "Choose a device";
/// Said when the patched folder is empty.
pub const NO_PATCHED: &str = "No patched APKs yet. They stay until you delete them.";
/// The most diff rows drawn.
const MAX_DIFF_ROWS: usize = 20_000;
/// Unchanged lines kept around a change in the diff.
const CONTEXT: usize = 3;
/// Characters of a line, a name or a note shown.
const LINE_LIMIT: usize = 2_000;
const NAME_LIMIT: usize = 300;
const NOTE_LIMIT: usize = 600;
/// Errors listed at most (the assembler stops at 200).
const MAX_ERRORS_SHOWN: usize = 200;

/// A core error as plain text: its title, then its next step.
pub fn error_text(e: &UserError) -> String {
    let title = clean(&e.title, NOTE_LIMIT);
    if e.next_step.is_empty() {
        title
    } else {
        format!(
            "{}. {}",
            title.trim_end_matches('.'),
            clean(&e.next_step, NOTE_LIMIT)
        )
    }
}

/// Characters of an error's details shown (the device's answer, the
/// system's error).
pub const DETAIL_LIMIT: usize = 2_000;

/// A failure as shown: its title and next step, and its details (the
/// device's answer, the system's error), plain and capped.
#[derive(Clone, PartialEq, Eq)]
pub struct Failure {
    pub text: String,
    pub detail: Option<String>,
}

impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Failure(text: {} bytes, detail: {:?} bytes)",
            self.text.len(),
            self.detail.as_ref().map(String::len)
        )
    }
}

impl Failure {
    pub fn of(e: &UserError) -> Failure {
        let detail = e.details.trim();
        Failure {
            text: error_text(e),
            detail: (!detail.is_empty()).then(|| clean(detail, DETAIL_LIMIT)),
        }
    }

    /// Plain text, without details.
    fn plain(text: impl Into<String>) -> Failure {
        Failure {
            text: text.into(),
            detail: None,
        }
    }

    /// The text in the warning colour, the details under it as small
    /// selectable text.
    pub fn ui(&self, ui: &mut Ui) {
        ui.colored_label(palette_of(ui).warn_text, self.text.as_str());
        if let Some(d) = &self.detail {
            let muted = palette_of(ui).muted;
            ui.add(
                Label::new(RichText::new(format!("Details: {d}")).small().color(muted))
                    .selectable(true)
                    .wrap(),
            );
        }
    }
}

/// Whether a build's refusal is one of the DEX writer's limits (its
/// reason is in the title), which [`WRITER_LIMITS`] explains.
fn is_limit(e: &UserError) -> bool {
    [
        WriteError::Full,
        WriteError::TooLarge,
        WriteError::StringsFull,
    ]
    .iter()
    .any(|w| e.title.ends_with(&w.to_string()))
}

/// The heading of the prompt about unsaved smali edits.
pub const SMALI_PROMPT_HEADING: &str = "Discard your smali edits?";
/// Its note: what is lost.
pub const SMALI_PROMPT_NOTE: &str = "These edits aren't in a patched APK. Use Build, then Create patched APK…, to keep them in a patched copy; closing drops them.";

/// The prompt about unsaved smali edits (window close, quit): the
/// classes with edits, Discard (labelled `discard`) and Cancel; the
/// choice made in this pass. As the file viewer's prompt, with no Save:
/// smali edits are kept only by creating a patched APK.
pub fn smali_prompt_body(
    ui: &mut Ui,
    rows: &[String],
    discard: &str,
) -> Option<crate::panels::workspace::PromptChoice> {
    use crate::panels::workspace::PromptChoice;
    let mut choice = None;
    ui.set_max_width(440.0);
    ui.heading(SMALI_PROMPT_HEADING);
    for r in rows {
        ui.add(Label::new(clean(r, NAME_LIMIT)).wrap());
    }
    small_note(ui, SMALI_PROMPT_NOTE);
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button(discard).clicked() {
            choice = Some(PromptChoice::Discard);
        }
        if ui.button("Cancel").clicked() {
            choice = Some(PromptChoice::Cancel);
        }
    });
    choice
}

/// The Create confirm (D19.1): the app and the file it writes, named as
/// the core names it at `now`.
pub fn create_confirm_text(src: &EditSource, now: OffsetDateTime) -> String {
    let path = src
        .folder
        .join(patched_name(&src.package, src.version_code, now));
    create_confirm(&src.package, &path)
}

/// The Delete confirm: the file's name, and its splits when it is a base
/// that has some.
pub fn delete_confirm_text(path: &Path, splits: usize) -> String {
    let name = file_label(path);
    match splits {
        0 => format!("Delete “{name}” from the patched folder? This can't be undone."),
        1 => {
            format!("Delete “{name}” and its split from the patched folder? This can't be undone.")
        }
        n => format!(
            "Delete “{name}” and its {n} splits from the patched folder? This can't be undone."
        ),
    }
}

/// A file's name, plain.
fn file_label(path: &Path) -> String {
    let name = path
        .file_name()
        .map_or_else(|| path.to_string_lossy(), |n| n.to_string_lossy());
    clean(&name, NAME_LIMIT)
}

/// Whether `path` names a split of a patched set (`…-split<k>.apk`).
fn is_split(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".apk"))
        .and_then(|n| n.rsplit_once("-split"))
        .is_some_and(|(_, k)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()))
}

/// The splits of base `base` among `files`.
fn splits_of(base: &Path, files: &[(PathBuf, u64)]) -> usize {
    let Some(stem) = base
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".apk"))
    else {
        return 0;
    };
    let prefix = format!("{stem}-split");
    files
        .iter()
        .filter(|(p, _)| {
            is_split(p)
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&prefix))
        })
        .count()
}

/// An assembler error's column, from the end of its message
/// ("… (column 21)").
pub fn error_column(message: &str) -> Option<u32> {
    message
        .strip_suffix(')')?
        .rsplit_once("(column ")?
        .1
        .parse()
        .ok()
}

/// What a build gave.
enum Built {
    /// The diff and summary, for the text at editor version `version`.
    Ok {
        preview: Box<BuildPreview>,
        rows: Vec<(DiffOp, String)>,
        version: u64,
    },
    /// The assembler's errors, each with its line.
    Errors(Vec<SmaliError>),
    /// The build was refused; `limit`: by one of the DEX writer's limits.
    Failed { failure: Failure, limit: bool },
}

/// The diff rows shown: the changed lines with [`CONTEXT`] unchanged lines
/// around each, a gap row for the lines left out, at most
/// [`MAX_DIFF_ROWS`].
fn diff_rows(p: &BuildPreview) -> Vec<(DiffOp, String)> {
    let a: Vec<String> = p.old.lines().map(|l| clean(l, LINE_LIMIT)).collect();
    let b: Vec<String> = p.new.lines().map(|l| clean(l, LINE_LIMIT)).collect();
    let near: Vec<bool> = {
        let changed: Vec<bool> = p.diff.iter().map(|l| l.op != DiffOp::Same).collect();
        (0..p.diff.len())
            .map(|i| {
                let lo = i.saturating_sub(CONTEXT);
                let hi = (i + CONTEXT + 1).min(changed.len());
                changed.get(lo..hi).is_some_and(|w| w.iter().any(|c| *c))
            })
            .collect()
    };
    let mut rows = Vec::new();
    let mut gap = 0usize;
    for (l, keep) in p.diff.iter().zip(near) {
        if rows.len() >= MAX_DIFF_ROWS {
            break;
        }
        if !keep {
            gap += 1;
            continue;
        }
        if gap > 0 {
            rows.push((DiffOp::Same, gap_text(gap)));
            gap = 0;
        }
        rows.push((l.op, unified_text(l, &a, &b)));
    }
    if gap > 0 && rows.len() < MAX_DIFF_ROWS {
        rows.push((DiffOp::Same, gap_text(gap)));
    }
    rows
}

fn gap_text(n: usize) -> String {
    match n {
        1 => "⋯ 1 unchanged line".to_owned(),
        n => format!("⋯ {n} unchanged lines"),
    }
}

/// The summary's lines (D19.1, D19.3): methods changed, added and removed,
/// the ids added, the DEX's size before and after, and the annotations
/// dropped.
pub fn summary_lines(p: &BuildPreview) -> Vec<String> {
    let s = &p.summary;
    let list = |label: &str, names: &[String]| {
        let shown: Vec<String> = names.iter().map(|n| clean(n, NAME_LIMIT)).collect();
        format!("{label} ({}): {}", names.len(), shown.join(", "))
    };
    let mut lines = Vec::new();
    if s.changed.is_empty() && s.added.is_empty() && s.removed.is_empty() {
        lines.push("No method changed.".to_owned());
    }
    if !s.changed.is_empty() {
        lines.push(list("Methods changed", &s.changed));
    }
    if !s.added.is_empty() {
        lines.push(list("Methods added", &s.added));
    }
    if !s.removed.is_empty() {
        lines.push(list("Methods removed", &s.removed));
    }
    let [strings, types, protos, fields, methods] = s.ids_added;
    lines.push(format!(
        "Ids added: {strings} strings, {types} types, {protos} prototypes, {fields} fields, {methods} methods"
    ));
    lines.push(format!(
        "DEX size: {} before, {} after",
        format_bytes(s.size_before),
        format_bytes(s.size_after)
    ));
    if !s.dropped_annotations.is_empty() {
        lines.push(list(
            "Annotations dropped with removed members",
            &s.dropped_annotations,
        ));
    }
    lines
}

/// One window's smali editor and its build and create.
#[derive(Default)]
pub struct PatchPane {
    id: Option<WorkbenchId>,
    class: Option<String>,
    source_ask: Option<u64>,
    source: Option<EditSource>,
    load_failed: Option<Failure>,
    too_large: bool,
    editor: Option<TextEditor>,
    build_ask: Option<u64>,
    built: Option<Built>,
    /// The Create confirm's text, while it is shown.
    confirm_create: Option<String>,
    create_ask: Option<u64>,
    /// Create said there is no key: the key confirm is shown.
    key_confirm: bool,
    /// The key is being made; Create goes again once it is there.
    awaiting_key: bool,
    created: Option<PathBuf>,
    /// The editor version the created patched APK was built from.
    created_version: Option<u64>,
    create_failed: Option<Failure>,
    out: Vec<PatchCommand>,
    opens: Vec<PathBuf>,
    /// "Back to the code" with edits not in a patched APK: its confirm.
    discard_confirm: bool,
}

impl fmt::Debug for PatchPane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PatchPane(class: {:?} bytes, text: {:?} bytes, built: {}, created: {})",
            self.class.as_ref().map(String::len),
            self.editor.as_ref().map(|e| e.text().len()),
            self.built.is_some(),
            self.created.is_some()
        )
    }
}

impl PatchPane {
    /// Opens the editor on class `class` (its descriptor) of workbench
    /// `id`: asks the core for its whole plain smali.
    pub fn open(&mut self, id: WorkbenchId, class: String) {
        let request = super::viewer::next_request();
        *self = PatchPane {
            id: Some(id),
            class: Some(class.clone()),
            source_ask: Some(request),
            ..PatchPane::default()
        };
        self.out.push(PatchCommand::Source { id, class, request });
    }

    pub fn is_open(&self) -> bool {
        self.class.is_some()
    }

    /// "Back to the code": closes the editor, or first asks when it holds
    /// edits no patched APK holds yet.
    pub fn ask_close(&mut self) {
        if self.unsaved() {
            self.discard_confirm = true;
        } else {
            self.close();
        }
    }

    /// Whether the text holds edits no patched APK holds: edited, and not
    /// the text the last patched APK was built from.
    pub fn unsaved(&self) -> bool {
        let Some(e) = &self.editor else {
            return false;
        };
        e.is_dirty() && self.created_version != Some(e.version())
    }

    /// The class being edited (its descriptor).
    pub fn class(&self) -> Option<&str> {
        self.class.as_deref()
    }

    /// The discard confirm's text, while shown.
    pub fn discard_confirm_text(&self) -> Option<String> {
        let class = self.class.as_deref()?;
        self.discard_confirm.then(|| {
            format!(
                "Discard your edits to {}? They aren't in a patched APK.",
                clean(class, NAME_LIMIT)
            )
        })
    }

    /// Back to the code (an unfinished build's answer is dropped).
    pub fn close(&mut self) {
        let out = std::mem::take(&mut self.out);
        let opens = std::mem::take(&mut self.opens);
        *self = PatchPane {
            out,
            opens,
            ..PatchPane::default()
        };
    }

    /// The editor's text.
    #[cfg(test)]
    pub fn text(&self) -> Option<&str> {
        self.editor.as_ref().map(TextEditor::text)
    }

    /// Replaces the editor's text (as typing would).
    #[cfg(test)]
    pub fn set_text(&mut self, text: &str) {
        if let Some(e) = &mut self.editor {
            e.replace_text(text.to_owned());
        }
    }

    pub fn take_commands(&mut self) -> Vec<PatchCommand> {
        std::mem::take(&mut self.out)
    }

    pub fn has_commands(&self) -> bool {
        !self.out.is_empty() || !self.opens.is_empty()
    }

    /// The patched APKs "Open patched APK" asked to open.
    pub fn take_opens(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.opens)
    }

    /// Why Build is off, if it is.
    pub fn build_problem(&self) -> Option<&'static str> {
        let e = self.editor.as_ref()?;
        if self.build_ask.is_some() {
            return Some(BUILDING);
        }
        if self.create_ask.is_some() {
            return Some(CREATING);
        }
        match &self.built {
            Some(Built::Ok { version, .. }) if *version == e.version() => Some(BUILT_ALREADY),
            _ => None,
        }
    }

    /// Assembles the text, rebuilds the DEX and shows the result.
    pub fn build(&mut self) {
        let (Some(id), Some(class), Some(e)) = (self.id, &self.class, &self.editor) else {
            return;
        };
        if self.build_problem().is_some() {
            return;
        }
        let request = super::viewer::next_request();
        self.build_ask = Some(request);
        self.confirm_create = None;
        self.created = None;
        self.create_failed = None;
        self.out.push(PatchCommand::Build {
            id,
            class: class.clone(),
            smali: e.text().to_owned(),
            request,
        });
    }

    /// Why "Create patched APK…" is off, if it is: only a build of the
    /// text as it is now enables it.
    pub fn create_problem(&self) -> Option<&'static str> {
        if self.source_ask.is_some() {
            return Some(LOADING);
        }
        if self.build_ask.is_some() {
            return Some(BUILDING);
        }
        if self.create_ask.is_some() || self.awaiting_key {
            return Some(CREATING);
        }
        let version = self.editor.as_ref().map(TextEditor::version);
        match &self.built {
            None => Some(BUILD_FIRST_REASON),
            Some(Built::Errors(_) | Built::Failed { .. }) => Some(FIX_ERRORS),
            Some(Built::Ok { version: v, .. }) if Some(*v) != version => Some(BUILD_AGAIN),
            Some(Built::Ok { .. }) => None,
        }
    }

    /// Shows the Create confirm (D19.1) with the file named at `now`.
    pub fn ask_create(&mut self, now: OffsetDateTime) {
        if self.create_problem().is_some() {
            return;
        }
        if let Some(src) = &self.source {
            self.confirm_create = Some(create_confirm_text(src, now));
        }
    }

    /// The Create confirm's text, while shown.
    #[cfg(test)]
    pub fn create_confirm_shown(&self) -> Option<&str> {
        self.confirm_create.as_deref()
    }

    /// The user confirmed: writes the patched APK.
    pub fn confirm_create(&mut self) {
        if self.confirm_create.take().is_none() || self.create_problem().is_some() {
            return;
        }
        self.send_create();
    }

    fn send_create(&mut self) {
        let Some(id) = self.id else {
            return;
        };
        let request = super::viewer::next_request();
        self.create_ask = Some(request);
        self.create_failed = None;
        self.out.push(PatchCommand::Create { id, request });
    }

    /// Whether the key confirm (Create found no key) is shown.
    #[cfg(test)]
    pub fn key_confirm_shown(&self) -> bool {
        self.key_confirm
    }

    /// The user confirmed "Create a local signing key?": the shared part
    /// makes it, and Create goes again once it is there.
    pub fn create_key(&mut self, shared: &mut PatchShared) {
        if !self.key_confirm || !shared.idle() {
            return;
        }
        self.key_confirm = false;
        self.awaiting_key = true;
        shared.create_key();
    }

    /// A key step ended (`present`: the key is there; `why`: its failure):
    /// Create goes again when this pane waited for the key, or says why it
    /// can't.
    pub fn key_ready(&mut self, present: bool, why: Option<Failure>) {
        if !std::mem::take(&mut self.awaiting_key) {
            return;
        }
        if present {
            self.send_create();
        } else {
            self.create_failed = Some(why.unwrap_or_else(|| Failure::plain(NO_KEY)));
        }
    }

    /// One answer: `Err` back when it isn't this pane's.
    pub fn answer(&mut self, request: u64, update: PatchUpdate) -> Result<(), Box<PatchUpdate>> {
        if request != 0 && self.source_ask == Some(request) {
            self.source_ask = None;
            match update {
                PatchUpdate::Source(src) => {
                    if src.smali.len() > EDIT_CAP {
                        self.too_large = true;
                    } else {
                        self.editor = Some(TextEditor::new(src.smali.clone(), Lang::Smali, false));
                    }
                    self.source = Some(src);
                }
                PatchUpdate::Failed(e) => self.load_failed = Some(Failure::of(&e)),
                _ => {}
            }
            return Ok(());
        }
        if request != 0 && self.build_ask == Some(request) {
            self.build_ask = None;
            self.built = match update {
                PatchUpdate::Built(Ok(preview)) => {
                    let rows = diff_rows(&preview);
                    let version = self.editor.as_ref().map_or(0, TextEditor::version);
                    Some(Built::Ok {
                        preview: Box::new(preview),
                        rows,
                        version,
                    })
                }
                PatchUpdate::Built(Err(errs)) => Some(Built::Errors(errs)),
                PatchUpdate::Failed(e) => Some(Built::Failed {
                    failure: Failure::of(&e),
                    limit: is_limit(&e),
                }),
                _ => None,
            };
            return Ok(());
        }
        if request != 0 && self.create_ask == Some(request) {
            self.create_ask = None;
            match update {
                PatchUpdate::Created(path) => {
                    self.created_version = match &self.built {
                        Some(Built::Ok { version, .. }) => Some(*version),
                        _ => None,
                    };
                    self.created = Some(path);
                }
                PatchUpdate::Failed(e) if e.title == NO_KEY => self.key_confirm = true,
                PatchUpdate::Failed(e) => self.create_failed = Some(Failure::of(&e)),
                _ => {}
            }
            return Ok(());
        }
        Err(Box::new(update))
    }

    /// "Open patched APK": the written file opens in a new workbench.
    pub fn open_created(&mut self) {
        if let Some(p) = &self.created {
            self.opens.push(p.clone());
        }
    }

    /// Puts the cursor at error `i`'s line and column.
    pub fn go_to_error(&mut self, i: usize) {
        let Some(Built::Errors(errs)) = &self.built else {
            return;
        };
        let Some(err) = errs.get(i) else {
            return;
        };
        let (line, column) = (err.line, error_column(&err.message).unwrap_or(1));
        if let Some(e) = &mut self.editor {
            e.go_to_line_column(line, column);
        }
    }

    /// Draws the pane: false when the user closed it.
    pub fn ui(&mut self, ui: &mut Ui, shared: &mut PatchShared, id: Id) -> bool {
        let class = self
            .class
            .as_deref()
            .map(|c| clean(c, NAME_LIMIT))
            .unwrap_or_default();
        let mut back = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("Edit smali: {class}")).strong());
            back = ui.button("Back to the code").clicked();
        });
        if back {
            self.ask_close();
        }
        if let Some(text) = self.discard_confirm_text() {
            let (mut yes, mut no) = (false, false);
            ui.group(|ui| {
                ui.add(Label::new(text).wrap());
                ui.horizontal(|ui| {
                    yes = ui.button("Discard edits").clicked();
                    no = ui.button("Keep editing").clicked();
                });
            });
            if yes {
                self.close();
            } else if no {
                self.discard_confirm = false;
            }
        }
        if !self.is_open() {
            return false;
        }
        if self.source_ask.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(LOADING);
            });
        }
        let warn = palette_of(ui).warn_text;
        if let Some(why) = &self.load_failed {
            why.ui(ui);
            return true;
        }
        if self.too_large {
            ui.colored_label(warn, TOO_LARGE);
            return true;
        }
        if self.editor.is_none() {
            return true;
        }
        small_note(ui, ANNOTATIONS_NOTE);
        small_note(ui, DEBUG_INFO_NOTE);
        self.buttons_ui(ui);
        self.confirms_ui(ui, shared);
        self.result_ui(ui);
        if let Some(e) = &mut self.editor {
            ui.separator();
            e.show(ui, id, &Highlighter::empty());
        }
        true
    }

    fn buttons_ui(&mut self, ui: &mut Ui) {
        let mut build = false;
        let mut create = false;
        ui.horizontal_wrapped(|ui| {
            let why_build = self.build_problem();
            build = ui
                .add_enabled(why_build.is_none(), Button::new("Build"))
                .clicked();
            if let Some(why) = why_build {
                small_note(ui, why);
            }
            let why_create = self.create_problem();
            create = ui
                .add_enabled(why_create.is_none(), Button::new("Create patched APK…"))
                .clicked();
            if let Some(why) = why_create {
                small_note(ui, why);
            }
        });
        if build {
            self.build();
        }
        if create {
            self.ask_create(OffsetDateTime::now_utc());
        }
    }

    fn confirms_ui(&mut self, ui: &mut Ui, shared: &mut PatchShared) {
        if let Some(text) = self.confirm_create.clone() {
            let (mut yes, mut no) = (false, false);
            ui.group(|ui| {
                ui.add(Label::new(text).wrap());
                ui.horizontal(|ui| {
                    yes = ui.button("Write patched APK").clicked();
                    no = ui.button("Cancel").clicked();
                });
            });
            if yes {
                self.confirm_create();
            } else if no {
                self.confirm_create = None;
            }
        }
        if self.key_confirm {
            let (mut yes, mut no) = (false, false);
            let idle = shared.idle();
            ui.group(|ui| {
                ui.add(Label::new(CREATE_KEY_CONFIRM).wrap());
                ui.horizontal_wrapped(|ui| {
                    yes = ui
                        .add_enabled(idle, Button::new("Create key and write"))
                        .clicked();
                    no = ui.button("Cancel").clicked();
                    if !idle {
                        small_note(ui, ONE_AT_A_TIME);
                    }
                });
            });
            if yes {
                self.create_key(shared);
            } else if no {
                self.key_confirm = false;
            }
        }
        if self.create_ask.is_some() || self.awaiting_key {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(CREATING);
            });
        }
        if let Some(why) = &self.create_failed {
            why.ui(ui);
        }
        if let Some(path) = self.created.clone() {
            let mut open = false;
            ui.group(|ui| {
                ui.colored_label(
                    palette_of(ui).ok_text,
                    format!(
                        "Patched APK written: {}",
                        clean(&path.to_string_lossy(), LINE_LIMIT)
                    ),
                );
                ui.horizontal_wrapped(|ui| {
                    open = ui.button("Open patched APK").clicked();
                    shared.file_buttons(ui, &path);
                });
                small_note(ui, ONE_CLASS_NOTE);
            });
            if open {
                self.open_created();
            }
        }
    }

    fn result_ui(&mut self, ui: &mut Ui) {
        if self.build_ask.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(BUILDING);
            });
        }
        let warn = palette_of(ui).warn_text;
        let mut go = None;
        match &self.built {
            None => {}
            Some(Built::Failed { failure, limit }) => {
                failure.ui(ui);
                if *limit {
                    small_note(ui, WRITER_LIMITS);
                }
            }
            Some(Built::Errors(errs)) => {
                ui.colored_label(
                    warn,
                    match errs.len() {
                        1 => "1 error: nothing was built.".to_owned(),
                        n => format!("{n} errors: nothing was built."),
                    },
                );
                small_note(ui, "Click an error to go to its line.");
                ScrollArea::vertical()
                    .id_salt("patch-errors")
                    .max_height(160.0)
                    .show(ui, |ui| {
                        for (i, e) in errs.iter().take(MAX_ERRORS_SHOWN).enumerate() {
                            let text =
                                format!("Line {}: {}", e.line, clean(&e.message, NOTE_LIMIT));
                            if ui.link(text).clicked() {
                                go = Some(i);
                            }
                        }
                    });
            }
            Some(Built::Ok { preview, rows, .. }) => {
                egui::CollapsingHeader::new("Build: summary and diff")
                    .default_open(true)
                    .show(ui, |ui| {
                    for line in summary_lines(preview) {
                        ui.add(Label::new(line).wrap());
                    }
                    if preview.too_different {
                        small_note(
                            ui,
                            "The old and new smali are too far apart for a line diff; the summary above lists what changed.",
                        );
                    } else if rows.is_empty() {
                        small_note(ui, "The smali printed from the rebuilt DEX is the same.");
                    } else {
                        let p = palette_of(ui);
                        let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
                        ScrollArea::both()
                            .id_salt("patch-diff")
                            .max_height(260.0)
                            .show_rows(ui, row_h, rows.len(), |ui, range| {
                                for (op, text) in rows.get(range).unwrap_or(&[]) {
                                    let colour = match op {
                                        DiffOp::Same => p.text,
                                        DiffOp::Removed => p.bad_text,
                                        DiffOp::Added => p.ok_text,
                                    };
                                    ui.label(RichText::new(text).monospace().color(colour));
                                }
                            });
                    }
                });
            }
        }
        if let Some(i) = go {
            self.go_to_error(i);
        }
    }
}

/// A device the install can choose.
#[derive(Clone, PartialEq, Eq)]
pub struct PatchDevice {
    pub id: String,
    pub name: String,
    pub api_level: String,
}

impl fmt::Debug for PatchDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PatchDevice(id: {} bytes, name: {} bytes, api: {:?})",
            self.id.len(),
            self.name.len(),
            self.api_level
        )
    }
}

/// The step of the shared part that runs (the core answers it with
/// request 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Busy {
    Key,
    Export,
    List,
    Delete,
    SaveCopy,
    Facts,
    Install,
}

/// The install of one patched base: the device chosen, what the confirm
/// says, the tick and how it ended.
struct InstallFlow {
    apk: PathBuf,
    device: Option<String>,
    facts: Option<InstallFacts>,
    tick: bool,
    failed: Option<Failure>,
    done: Option<String>,
}

/// What every workbench window shows the same: the patched folder, the
/// install and the signing key.
#[derive(Default)]
pub struct PatchShared {
    files: Option<(Vec<(PathBuf, u64)>, u64)>,
    asked: bool,
    busy: Option<Busy>,
    /// The last step's outcome, and a failure.
    notice: Option<String>,
    failed: Option<Failure>,
    delete_confirm: Option<PathBuf>,
    replace_confirm: bool,
    install: Option<InstallFlow>,
    devices: Vec<PatchDevice>,
    out: Vec<PatchCommand>,
    /// "Open" on a list row.
    opens: Vec<PathBuf>,
}

impl fmt::Debug for PatchShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PatchShared(files: {:?}, busy: {:?}, install: {}, devices: {})",
            self.files.as_ref().map(|(f, _)| f.len()),
            self.busy,
            self.install.is_some(),
            self.devices.len()
        )
    }
}

impl PatchShared {
    /// No step of the shared part runs.
    pub fn idle(&self) -> bool {
        self.busy.is_none()
    }

    fn start(&mut self, busy: Busy, cmd: PatchCommand) {
        self.busy = Some(busy);
        self.failed = None;
        self.notice = None;
        self.out.push(cmd);
    }

    pub fn take_commands(&mut self) -> Vec<PatchCommand> {
        std::mem::take(&mut self.out)
    }

    pub fn take_opens(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.opens)
    }

    pub fn has_commands(&self) -> bool {
        !self.out.is_empty() || !self.opens.is_empty()
    }

    /// The running devices the install can choose.
    pub fn set_devices(&mut self, devices: Vec<PatchDevice>) {
        self.devices = devices;
    }

    /// Lists the patched folder (again).
    pub fn refresh(&mut self) {
        self.asked = true;
        if self.idle() {
            self.start(Busy::List, PatchCommand::List);
        }
    }

    pub fn create_key(&mut self) {
        if self.idle() {
            self.start(Busy::Key, PatchCommand::CreateKey);
        }
    }

    /// "Replace signing key…": shows its warning.
    pub fn ask_replace_key(&mut self) {
        self.replace_confirm = true;
    }

    pub fn confirm_replace_key(&mut self) {
        if std::mem::take(&mut self.replace_confirm) && self.idle() {
            self.start(Busy::Key, PatchCommand::ReplaceKey);
        }
    }

    pub fn export_certificate(&mut self, dest: PathBuf) {
        if self.idle() {
            self.start(Busy::Export, PatchCommand::ExportCertificate { dest });
        }
    }

    pub fn save_copy(&mut self, apk: PathBuf, dest: PathBuf) {
        if self.idle() {
            self.start(Busy::SaveCopy, PatchCommand::SaveCopy { apk, dest });
        }
    }

    /// Reveal answers only when it fails (shown as a notice then).
    pub fn reveal(&mut self, apk: PathBuf) {
        if self.idle() {
            self.notice = None;
            self.failed = None;
            self.out.push(PatchCommand::Reveal(apk));
        }
    }

    /// "Delete…": shows the confirm naming the file.
    pub fn ask_delete(&mut self, path: PathBuf) {
        self.delete_confirm = Some(path);
    }

    /// The Delete confirm's text, while shown.
    pub fn delete_confirm_text(&self) -> Option<String> {
        let path = self.delete_confirm.as_ref()?;
        let splits = match (&self.files, is_split(path)) {
            (Some((files, _)), false) => splits_of(path, files),
            _ => 0,
        };
        Some(delete_confirm_text(path, splits))
    }

    pub fn confirm_delete(&mut self) {
        if let Some(path) = self.delete_confirm.take()
            && self.idle()
        {
            self.start(Busy::Delete, PatchCommand::Delete(path));
        }
    }

    /// "Install…" on a patched base: the device picker.
    pub fn start_install(&mut self, apk: PathBuf) {
        self.install = Some(InstallFlow {
            apk,
            device: None,
            facts: None,
            tick: false,
            failed: None,
            done: None,
        });
    }

    /// Why device `d` can't be chosen, if it can't.
    fn device_problem(d: &PatchDevice) -> Option<&'static str> {
        (!api_supported(&d.api_level)).then_some(NEEDS_ANDROID_7)
    }

    /// The device chosen: asks what the confirm says.
    pub fn choose_device(&mut self, device: String) {
        let Some(flow) = &mut self.install else {
            return;
        };
        if !self.busy.is_none() {
            return;
        }
        flow.device = Some(device.clone());
        flow.facts = None;
        flow.tick = false;
        flow.failed = None;
        flow.done = None;
        let apk = flow.apk.clone();
        self.start(Busy::Facts, PatchCommand::InstallFacts { device, apk });
    }

    /// The install confirm's text, once the facts came.
    pub fn install_confirm_text(&self) -> Option<String> {
        let facts = self.install.as_ref()?.facts.as_ref()?;
        // Whole: the core made it plain, and a cut could drop the
        // uninstall and data-loss sentence or the tick's words.
        Some(aemu_core::sanitize_line(&facts.confirm, false))
    }

    /// Replaces the install confirm's text (tests).
    #[cfg(test)]
    pub fn set_confirm_for_test(&mut self, text: String) {
        if let Some(f) = self.install.as_mut().and_then(|f| f.facts.as_mut()) {
            f.confirm = text;
        }
    }

    /// Ticks (or not) "Install the older patched build".
    pub fn set_tick(&mut self, tick: bool) {
        if let Some(flow) = &mut self.install {
            flow.tick = tick;
        }
    }

    /// Why Install is off, if it is.
    pub fn install_problem(&self) -> Option<&'static str> {
        let Some(flow) = &self.install else {
            return Some(CHOOSE_DEVICE);
        };
        if !self.idle() {
            return Some(ONE_AT_A_TIME);
        }
        let Some(facts) = &flow.facts else {
            return Some(CHOOSE_DEVICE);
        };
        if facts.needs_tick && !flow.tick {
            return Some("Tick “Install the older patched build” first");
        }
        None
    }

    /// The user confirmed: installs, bound to what the confirm showed (the
    /// installed version, or none).
    pub fn confirm_install(&mut self) {
        if self.install_problem().is_some() {
            return;
        }
        let Some(flow) = &self.install else {
            return;
        };
        let Some(facts) = &flow.facts else {
            return;
        };
        let cmd = PatchCommand::Install {
            device: facts.device.clone(),
            apk: facts.apk.clone(),
            package: facts.package.clone(),
            patched: facts.patched,
            confirmed_installed: facts.installed.clone(),
            accept_older: facts.needs_tick && flow.tick,
        };
        self.start(Busy::Install, cmd);
    }

    /// The last failure of the shared part, as shown.
    pub fn failure(&self) -> Option<&Failure> {
        self.failed.as_ref()
    }

    /// A request-0 answer. `Some(present)` when it was a key step's.
    pub fn answer(&mut self, update: PatchUpdate) -> Option<bool> {
        let busy = self.busy.take();
        let mut key = None;
        match update {
            PatchUpdate::List { files, total } => {
                self.files = Some((files, total));
                if busy == Some(Busy::Delete) {
                    self.notice = Some("Deleted".to_owned());
                }
            }
            PatchUpdate::Key { present } => {
                key = Some(present);
                self.notice = Some(if present {
                    "The local signing key is ready".to_owned()
                } else {
                    "There is no signing key".to_owned()
                });
            }
            PatchUpdate::Exported(p) => {
                self.notice = Some(format!(
                    "Certificate saved to {}",
                    clean(&p.to_string_lossy(), LINE_LIMIT)
                ));
            }
            PatchUpdate::Saved(p) => {
                self.notice = Some(format!(
                    "Copy saved to {}",
                    clean(&p.to_string_lossy(), LINE_LIMIT)
                ));
            }
            PatchUpdate::InstallFacts(facts) => {
                if let Some(flow) = &mut self.install
                    && flow.apk == facts.apk
                    && flow.device.as_deref() == Some(facts.device.as_str())
                {
                    flow.facts = Some(facts);
                }
            }
            PatchUpdate::Installed => {
                if let Some(flow) = &mut self.install {
                    let name = self
                        .devices
                        .iter()
                        .find(|d| Some(&d.id) == flow.device.as_ref())
                        .map_or_else(
                            || clean(flow.device.as_deref().unwrap_or_default(), NAME_LIMIT),
                            |d| clean(&d.name, NAME_LIMIT),
                        );
                    flow.facts = None;
                    flow.done = Some(format!("Installed on {name}"));
                }
            }
            PatchUpdate::Failed(e) => {
                let text = Failure::of(&e);
                match (busy, &mut self.install) {
                    (Some(Busy::Facts | Busy::Install), Some(flow)) => {
                        flow.facts = None;
                        flow.failed = Some(text);
                    }
                    _ => self.failed = Some(text),
                }
                if busy == Some(Busy::Key) {
                    key = Some(false);
                }
            }
            // Answers with a request go to the windows.
            PatchUpdate::Source(_) | PatchUpdate::Built(_) | PatchUpdate::Created(_) => {
                self.busy = busy;
            }
        }
        key
    }

    /// Reveal and Save a copy… of one patched file.
    pub fn file_buttons(&mut self, ui: &mut Ui, path: &Path) {
        let idle = self.idle();
        if ui.add_enabled(idle, Button::new("Reveal")).clicked() {
            self.reveal(path.to_path_buf());
        }
        if ui.add_enabled(idle, Button::new("Save a copy…")).clicked()
            && let Some(dest) = crate::pickers::pick_patched_copy(&file_label(path))
        {
            self.save_copy(path.to_path_buf(), dest);
        }
        if !idle {
            small_note(ui, ONE_AT_A_TIME);
        }
    }

    /// The "Patched APKs" section: the list with its total size, each
    /// file's actions, the install and the signing key.
    pub fn ui(&mut self, ui: &mut Ui) {
        if !self.asked {
            self.refresh();
        }
        if let Some(busy) = self.busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(match busy {
                    Busy::Key => "Making the signing key…",
                    Busy::Export => "Saving the certificate…",
                    Busy::List => "Listing the patched APKs…",
                    Busy::Delete => "Deleting…",
                    Busy::SaveCopy => "Saving the copy…",
                    Busy::Facts => "Reading the app on the device…",
                    Busy::Install => "Installing…",
                });
            });
        }
        if let Some(n) = &self.notice {
            small_note(ui, n);
        }
        if let Some(why) = &self.failed {
            why.ui(ui);
        }
        self.list_ui(ui);
        self.delete_ui(ui);
        self.install_ui(ui);
        ui.separator();
        self.key_ui(ui);
    }

    fn list_ui(&mut self, ui: &mut Ui) {
        let Some((files, total)) = self.files.clone() else {
            return;
        };
        small_note(ui, &total_text(files.len(), total));
        if files.is_empty() {
            small_note(ui, NO_PATCHED);
            return;
        }
        let idle = self.idle();
        for (path, size) in &files {
            ui.label(format!("{} · {}", file_label(path), format_bytes(*size)));
            ui.horizontal_wrapped(|ui| {
                let split = is_split(path);
                if !split && ui.button("Open").clicked() {
                    self.opens.push(path.clone());
                }
                if !split && ui.add_enabled(idle, Button::new("Install…")).clicked() {
                    self.start_install(path.clone());
                }
                self.file_buttons(ui, path);
                if ui.add_enabled(idle, Button::new("Delete…")).clicked() {
                    self.ask_delete(path.clone());
                }
                if split {
                    small_note(ui, "A split: it installs with its base");
                }
            });
        }
        if files.len() >= aemu_core::MAX_PATCHED_LISTED {
            small_note(
                ui,
                "The list stops here; the total counts every patched APK.",
            );
        }
    }

    fn delete_ui(&mut self, ui: &mut Ui) {
        let Some(text) = self.delete_confirm_text() else {
            return;
        };
        let (mut yes, mut no) = (false, false);
        let idle = self.idle();
        ui.group(|ui| {
            ui.add(Label::new(text).wrap());
            ui.horizontal_wrapped(|ui| {
                yes = ui.add_enabled(idle, Button::new("Delete")).clicked();
                no = ui.button("Cancel").clicked();
                if !idle {
                    small_note(ui, ONE_AT_A_TIME);
                }
            });
        });
        if yes {
            self.confirm_delete();
        } else if no {
            self.delete_confirm = None;
        }
    }

    fn install_ui(&mut self, ui: &mut Ui) {
        let Some(flow) = &self.install else {
            return;
        };
        let ok = palette_of(ui).ok_text;
        let apk = file_label(&flow.apk);
        let chosen = flow.device.clone();
        let failed = flow.failed.clone();
        let done = flow.done.clone();
        let needs_tick = flow.facts.as_ref().is_some_and(|f| f.needs_tick);
        let splits = flow.facts.as_ref().map_or(0, |f| f.splits);
        let mut tick = flow.tick;
        let mut choose = None;
        let mut install = false;
        let mut cancel = false;
        let confirm = self.install_confirm_text();
        let why = self.install_problem();
        let idle = self.idle();
        ui.group(|ui| {
            ui.label(RichText::new(format!("Install {apk}")).strong());
            if self.devices.is_empty() {
                small_note(ui, NO_RUNNING_DEVICE);
            }
            for d in &self.devices {
                ui.horizontal_wrapped(|ui| {
                    let problem = Self::device_problem(d);
                    let picked = chosen.as_deref() == Some(d.id.as_str());
                    if ui
                        .add_enabled(
                            problem.is_none() && idle,
                            egui::Button::selectable(picked, clean(&d.name, NAME_LIMIT)),
                        )
                        .clicked()
                    {
                        choose = Some(d.id.clone());
                    }
                    if let Some(why) = problem {
                        small_note(ui, why);
                    }
                });
            }
            if let Some(text) = &confirm {
                ui.add(Label::new(text.as_str()).wrap());
                if splits > 0 {
                    small_note(
                        ui,
                        &format!("With its {splits} re-signed split(s), installed together."),
                    );
                }
                if needs_tick {
                    ui.checkbox(&mut tick, OLDER_TICK);
                }
            }
            if let Some(why) = &failed {
                why.ui(ui);
            }
            if let Some(done) = &done {
                ui.colored_label(ok, done);
            }
            ui.horizontal_wrapped(|ui| {
                install = ui
                    .add_enabled(why.is_none(), Button::new("Install"))
                    .clicked();
                cancel = ui.button("Close").clicked();
                if let Some(why) = why {
                    small_note(ui, why);
                }
            });
        });
        self.set_tick(tick);
        if let Some(d) = choose {
            self.choose_device(d);
        }
        if install {
            self.confirm_install();
        }
        if cancel {
            self.install = None;
        }
    }

    fn key_ui(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("Signing key").strong());
        small_note(
            ui,
            "Patched APKs are signed with a local key kept only on this computer (made on the first Create).",
        );
        let idle = self.idle();
        let (mut replace, mut export) = (false, false);
        ui.horizontal_wrapped(|ui| {
            replace = ui
                .add_enabled(idle, Button::new("Replace signing key…"))
                .clicked();
            export = ui
                .add_enabled(idle, Button::new("Export signing certificate…"))
                .clicked();
            if !idle {
                small_note(ui, ONE_AT_A_TIME);
            }
        });
        if replace {
            self.ask_replace_key();
        }
        if export && let Some(dest) = crate::pickers::pick_signing_certificate() {
            self.export_certificate(dest);
        }
        if self.replace_confirm {
            let (mut yes, mut no) = (false, false);
            ui.group(|ui| {
                ui.add(Label::new(REPLACE_KEY_CONFIRM).wrap());
                ui.horizontal_wrapped(|ui| {
                    yes = ui.add_enabled(idle, Button::new("Replace key")).clicked();
                    no = ui.button("Cancel").clicked();
                });
            });
            if yes {
                self.confirm_replace_key();
            } else if no {
                self.replace_confirm = false;
            }
        }
    }
}

/// "N files · X in total".
pub fn total_text(files: usize, total: u64) -> String {
    let s = if files == 1 { "" } else { "s" };
    format!("{files} file{s} · {} in total", format_bytes(total))
}

#[cfg(test)]
mod tests;
