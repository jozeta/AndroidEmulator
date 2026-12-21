//! The file viewer, a sub-view of the Files tab. It opens a file in the
//! view that fits it (`open`: the editor for text, the hex view for the
//! rest, compiled Android XML decoded read-only, files over 4 MiB paged),
//! shows its facts (`facts`), and holds the tools that work on it: the view
//! switch, Format and Minify, the format and encoding pickers, Decode
//! (`decode`), Copy all and the "⋯" menu (Download…, Properties, Open as
//! hex). A SQLite file opens in the Database view (`db`) instead.
//!
//! The file comes from the device and is hostile: everything drawn is
//! plain text (the editor and the hex view draw control and direction
//! characters visibly), nothing is rendered or run, and nothing here logs.
//! `Debug` of the types that hold content shows lengths only.
//!
//! One form of the file is editable at a time: the text when it decodes
//! without loss (or was reopened as Latin-1), else the bytes in the hex
//! view. The other view is read-only and follows the edits when it is
//! shown.

pub mod db;
mod decode;
pub mod diffview;
#[cfg(test)]
mod diffview_tests;
mod facts;
pub(crate) use facts::{access_text, mode_text};
pub(crate) use source::next_request;
mod open;
pub mod save;
pub(crate) use save::{local_time, local_time_text};
#[cfg(test)]
mod save_tests;
mod source;
#[cfg(test)]
mod tests;

use self::db::{COPY_FAILED, DbPane, OVER_CAP_NOTE};
use self::decode::{DecodePanel, SELECT_FIRST};
use self::facts::{FactsStrip, Size, small};
use self::open::{Built, NOT_TEXT, PAGED_NOTE, RENDER_CUT, SQLITE_NOTE};
use self::source::{DeviceHexSource, PAGE_FAILED, SearchAnswer, StringsAnswer};
use super::editor::TextEditor;
use super::hexview::{HexAction, HexView, NoSource, offset_digits};
use super::highlight::Lang;
use crate::pickers::Pick;
use crate::widgets::{muted, truncate};
use aemu_core::{
    Command, DB_COPY_CAP, DeviceKind, DownloadItem, EDIT_CAP, EncodeError, FileFacts, FileMatch,
    FileProperties, FileType, HEX_PAGE, HexFile, Highlighter, LineEnding, MAX_PREF_ROWS, PrefEntry,
    SearchStats, StringRun, TextEncoding, ToolCommand, ViewKind, decode_latin1, encode_text,
    file_type, hex_rows, is_database_file, minify_json, minify_xml, pretty_json, pretty_xml,
    sanitize_line,
};
use egui::{Button, Id, Key, Label, RichText, ScrollArea, TextWrapMode, Ui};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Bytes of a hex dump put on the clipboard by Copy all.
const COPY_HEX_BYTES: usize = 64 * 1024;
/// Bytes per hex row.
const HEX_WIDTH: usize = 16;
/// Characters of a preference value shown in its cell.
const CELL_LIMIT: usize = 300;
/// The most bytes of a selection that Decode takes.
const MAX_DECODE_SELECTION: u64 = 4 * 1024 * 1024;
/// Said while the edits block a reopen.
const EDITS_FIRST: &str = "Undo your edits first: reopening reads the file as opened";
/// Said when Format or Minify can't read the text.
const NOT_WELL_FORMED: &str = "Not well-formed: it can't be formatted";
/// Format or Minify refused: the result would pass the edit cap.
const FORMAT_TOO_BIG: &str = "Formatted text would be over 4 MiB";

/// The formats the Language picker offers.
const LANGS: [(Lang, &str); 15] = [
    (Lang::Plain, "Plain text"),
    (Lang::Json, "JSON"),
    (Lang::Xml, "XML"),
    (Lang::Html, "HTML"),
    (Lang::JavaScript, "JavaScript"),
    (Lang::TypeScript, "TypeScript"),
    (Lang::Css, "CSS"),
    (Lang::Sql, "SQL"),
    (Lang::Yaml, "YAML"),
    (Lang::Ini, "INI / properties"),
    (Lang::Shell, "Shell"),
    (Lang::Kotlin, "Kotlin"),
    (Lang::Java, "Java"),
    (Lang::Smali, "smali"),
    (Lang::Markdown, "Markdown"),
];

/// How the file is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The text in the editor.
    Text,
    Hex,
    /// The `shared_prefs` table.
    Table,
    /// Compiled Android XML as readable XML.
    Rendered,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Mode::Text => "Text",
            Mode::Hex => "Hex",
            Mode::Table => "Table",
            Mode::Rendered => "Rendered",
        }
    }
}

/// How a file is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAs {
    /// In the view that fits it.
    Auto,
    /// In the hex view.
    Hex,
}

/// Where to go once the file is open (a search result).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoTo {
    /// A line of the text (1 is the first).
    Line(u32),
    /// A byte, in the hex view.
    Offset(u64),
}

/// The parts of a `FileContent` answer.
pub struct FileContentParts {
    pub path: String,
    pub facts: FileFacts,
    pub bytes: Vec<u8>,
    pub truncated: bool,
    pub sha256: Option<String>,
}

impl std::fmt::Debug for FileContentParts {
    /// Lengths only: the bytes are file content.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileContentParts")
            .field("path_len", &self.path.len())
            .field("bytes", &self.bytes.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// What the viewer asks of the Files tab after a pass.
#[derive(Debug, Default)]
pub struct ViewerOut {
    /// Back to the list.
    pub back: bool,
    /// Show this file picker.
    pub pick: Option<Pick>,
    /// Read the file again from the device (Reload after a conflict, or a
    /// restored backup).
    pub reload: bool,
}

/// The id of the viewer's text editor in the Files tab of device `id`.
pub fn editor_id(id: &str) -> Id {
    Id::unique(("viewer-editor", id))
}

fn rendered_id(id: &str) -> Id {
    Id::unique(("viewer-rendered", id))
}

fn page_text_id(id: &str) -> Id {
    Id::unique(("viewer-page-text", id))
}

fn hex_id(id: &str) -> Id {
    Id::unique(("viewer-hex", id))
}

fn encoding_label(e: TextEncoding) -> &'static str {
    match e {
        TextEncoding::Utf8 => "UTF-8",
        TextEncoding::Utf8Bom => "UTF-8 with BOM",
        TextEncoding::Utf16LeBom => "UTF-16 LE",
        TextEncoding::Utf16BeBom => "UTF-16 BE",
        TextEncoding::Latin1 => "Latin-1",
    }
}

fn ending_label(e: LineEnding) -> &'static str {
    match e {
        LineEnding::Lf => "LF",
        LineEnding::CrLf => "CRLF",
        LineEnding::Mixed => "Mixed line endings",
        LineEnding::None => "No line breaks",
    }
}

fn lang_label(lang: Lang) -> &'static str {
    LANGS
        .iter()
        .find(|(l, _)| *l == lang)
        .map_or("Plain text", |(_, s)| s)
}

/// What is selected, for Decode.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Sel {
    /// Bytes of the editor's text.
    Text(Range<usize>),
    /// Bytes of the rendered XML.
    Rendered(Range<usize>),
    /// Bytes of the file (the hex view).
    Bytes(Range<u64>),
}

/// Lets one viewer build run at a time in a device's Files tab: a file
/// opened while another is still being made into views waits until that
/// build has ended (a replaced viewer's build stops at its next step).
#[derive(Debug, Default, Clone)]
pub struct BuildSlot(Arc<SlotState>);

#[derive(Default)]
pub struct SlotState {
    /// A build holds the slot.
    taken: AtomicBool,
    /// Build threads running now, and the most that ever ran at once.
    threads: AtomicUsize,
    peak: AtomicUsize,
    /// Database copies whose view went (with its viewer, or for hex): the
    /// Files tab sends their `CloseDatabase` at its next pass.
    closed_dbs: std::sync::Mutex<Vec<std::path::PathBuf>>,
}

impl std::fmt::Debug for SlotState {
    /// No paths: the copies are named after device files.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotState")
            .field("taken", &self.taken)
            .field("threads", &self.threads)
            .finish_non_exhaustive()
    }
}

impl BuildSlot {
    /// The database copy `local` is no longer shown: it is to be closed.
    fn database_closed(&self, local: std::path::PathBuf) {
        self.0
            .closed_dbs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(local);
    }

    /// The copies to close (each once).
    pub fn take_closed_databases(&self) -> Vec<std::path::PathBuf> {
        std::mem::take(
            &mut *self
                .0
                .closed_dbs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// How many build threads run now.
    #[cfg(test)]
    pub fn running(&self) -> usize {
        self.0.threads.load(Ordering::SeqCst)
    }

    /// The most build threads that ran at once.
    #[cfg(test)]
    pub fn peak(&self) -> usize {
        self.0.peak.load(Ordering::SeqCst)
    }

    /// Takes the slot if it is free; it is free again when the guard goes.
    fn take(&self) -> Option<SlotGuard> {
        self.0
            .taken
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| SlotGuard(self.0.clone()))
    }
}

/// Holds the build slot while a build runs (on the build's thread).
struct SlotGuard(Arc<SlotState>);

impl SlotGuard {
    /// Counts the build thread as running until the guard goes.
    fn running(self) -> RunningGuard {
        let now = self.0.threads.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.peak.fetch_max(now, Ordering::SeqCst);
        RunningGuard(self)
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.taken.store(false, Ordering::SeqCst);
    }
}

struct RunningGuard(SlotGuard);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        (self.0).0.threads.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A file of at most the edit cap, held in memory.
struct Ready {
    kind: ViewKind,
    file_type: FileType,
    note: Option<&'static str>,
    /// The bytes as opened, or as last saved (the device confirmed their
    /// SHA-256).
    bytes: Vec<u8>,
    /// Whether the edits differ from `bytes`, for the editor and hex
    /// versions it was worked out at (a compare of up to 4 MiB, made once
    /// per change, not per frame).
    differs: std::cell::Cell<Option<((u64, u64), bool)>>,
    /// The encoding of an editable text.
    encoding: Option<(TextEncoding, LineEnding)>,
    /// The Text view: editable when `encoding` is set, else read-only.
    editor: Option<TextEditor>,
    rendered: Option<TextEditor>,
    render_cut: bool,
    prefs: Option<Vec<PrefEntry>>,
    prefs_cut: bool,
    hex: HexView,
    /// The bytes a read-only hex view shows (an editable one holds its own).
    hex_bytes: Vec<u8>,
    /// Changes of the text, and the change the hex view was made from.
    text_changes: u64,
    hex_made_at: u64,
    /// Changes of the bytes, and the change the text view was made from.
    hex_changes: u64,
    text_made_at: u64,
    mode: Mode,
    modes: Vec<Mode>,
    lang: Lang,
    /// Why the last Format, Minify or reopen did nothing.
    tool_note: Option<&'static str>,
}

impl Ready {
    fn new(path: &str, b: Built) -> Ready {
        let file = HexFile::Device { path: path.into() };
        let encoding = b.text.as_ref().map(|t| (t.encoding, t.ending));
        let editor = match (b.text, b.lossy) {
            (Some(t), _) => Some(TextEditor::new(t.text, b.lang, false)),
            (None, Some(l)) => Some(TextEditor::new(l, Lang::Plain, true)),
            (None, None) => None,
        };
        let (rendered, render_cut) = match b.rendered {
            Some((xml, cut)) => (Some(TextEditor::new(xml, Lang::Xml, true)), cut),
            None => (None, false),
        };
        let mut hex = HexView::in_memory(file, b.bytes.clone());
        // A database (or its companion) stays read-only hex: only the
        // Database view writes it.
        let hex_bytes = if encoding.is_some() || is_database_file(path, &b.bytes) {
            b.bytes.clone()
        } else {
            hex.enable_editing();
            Vec::new()
        };
        let modes = if b.prefs.is_some() {
            vec![Mode::Table, Mode::Text, Mode::Hex]
        } else if encoding.is_some() {
            vec![Mode::Text, Mode::Hex]
        } else if rendered.is_some() {
            vec![Mode::Rendered, Mode::Hex]
        } else {
            vec![Mode::Hex, Mode::Text]
        };
        Ready {
            kind: b.kind,
            file_type: b.file_type,
            note: b.note,
            bytes: b.bytes,
            differs: std::cell::Cell::new(None),
            encoding,
            editor,
            rendered,
            render_cut,
            prefs: b.prefs,
            prefs_cut: b.prefs_cut,
            hex,
            hex_bytes,
            text_changes: 0,
            hex_made_at: 0,
            hex_changes: 0,
            text_made_at: 0,
            mode: modes[0],
            modes,
            lang: b.lang,
            tool_note: None,
        }
    }

    /// The file read as Latin-1 (every byte one character): editable text.
    fn latin1(path: &str, kind: ViewKind, bytes: Vec<u8>) -> Ready {
        let t = decode_latin1(&bytes);
        let lang = crate::panels::syntax::detect_lang(path, open::head(&t.text, 8 * 1024));
        Ready::new(
            path,
            Built {
                kind,
                file_type: file_type(&bytes),
                text: Some(t),
                lossy: None,
                rendered: None,
                prefs: None,
                prefs_cut: false,
                lang,
                note: None,
                bytes,
            },
        )
    }

    /// The edits differ from the bytes opened or last saved. The undo depth
    /// tells it, except after a save that didn't hold the edits typed
    /// meanwhile: then no depth is the saved state, and the bytes are
    /// compared with the saved ones.
    fn is_dirty(&self) -> bool {
        let text = match (&self.encoding, &self.editor) {
            (Some(_), Some(ed)) => ed.dirty_state(),
            _ => Some(false),
        };
        match (text, self.hex.dirty_state()) {
            (Some(true), _) | (_, Some(true)) => true,
            (Some(false), Some(false)) => false,
            _ => self.differs_from_saved(),
        }
    }

    /// The bytes the edits would write differ from `bytes`.
    fn differs_from_saved(&self) -> bool {
        let key = (
            self.editor.as_ref().map_or(0, TextEditor::version),
            self.hex.version(),
        );
        if let Some((at, differs)) = self.differs.get()
            && at == key
        {
            return differs;
        }
        let differs = self.current_bytes().map_or(true, |now| now != self.bytes);
        self.differs.set(Some((key, differs)));
        differs
    }

    /// The device has `bytes` now. `edits_held`: they are the edits as
    /// they are now; else edits were typed while it saved, and no undo
    /// depth is the saved state any more.
    fn saved_as(&mut self, bytes: Vec<u8>, edits_held: bool) {
        self.bytes = bytes;
        self.differs.set(None);
        if let Some(ed) = self.editor.as_mut() {
            if edits_held {
                ed.mark_saved();
            } else {
                ed.forget_clean();
            }
        }
        if edits_held {
            self.hex.mark_saved();
        } else {
            self.hex.forget_clean();
        }
    }

    /// The bytes the file would be written as: the text encoded back, or
    /// the edited bytes.
    fn current_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        match (&self.encoding, &self.editor) {
            (Some((enc, end)), Some(ed)) => encode_text(ed.text(), *enc, *end),
            _ => Ok(self
                .hex
                .edited_bytes()
                .map_or_else(|| self.bytes.clone(), <[u8]>::to_vec)),
        }
    }

    /// The bytes the hex view shows now.
    fn hex_view_bytes(&self) -> &[u8] {
        self.hex.edited_bytes().unwrap_or(&self.hex_bytes)
    }

    /// Makes the shown view follow the edits made in the other one.
    fn sync(&mut self, path: &str) {
        match self.mode {
            Mode::Hex if self.encoding.is_some() && self.hex_made_at != self.text_changes => {
                match self.current_bytes() {
                    Ok(bytes) => {
                        let file = HexFile::Device { path: path.into() };
                        self.hex = HexView::in_memory(file, bytes.clone());
                        self.hex_bytes = bytes;
                        self.hex_made_at = self.text_changes;
                    }
                    Err(_) => {
                        self.tool_note =
                            Some("The text has characters Latin-1 can't hold: the hex is older");
                    }
                }
            }
            Mode::Text if self.encoding.is_none() && self.text_made_at != self.hex_changes => {
                if let Some(bytes) = self.hex.edited_bytes() {
                    let text = String::from_utf8_lossy(bytes).into_owned();
                    self.editor = Some(TextEditor::new(text, Lang::Plain, true));
                }
                self.text_made_at = self.hex_changes;
            }
            _ => {}
        }
    }

    /// Format (indent) or minify the text as JSON or XML; `None` when it
    /// isn't well-formed or the format has neither.
    fn formatted(&self, minify: bool) -> Option<String> {
        self.encoding?;
        let text = self.editor.as_ref()?.text();
        match (self.lang, minify) {
            (Lang::Json, false) => pretty_json(text),
            (Lang::Json, true) => minify_json(text),
            (Lang::Xml, false) => pretty_xml(text),
            (Lang::Xml, true) => minify_xml(text),
            _ => None,
        }
    }

    fn can_reformat(&self) -> bool {
        self.encoding.is_some() && matches!(self.lang, Lang::Json | Lang::Xml)
    }

    fn reformat(&mut self, minify: bool) {
        match self.formatted(minify) {
            // Refused before the text is touched: no undo step.
            Some(text) if text.len() > EDIT_CAP => self.tool_note = Some(FORMAT_TOO_BIG),
            Some(text) => {
                if let Some(ed) = self.editor.as_mut() {
                    ed.replace_text(text);
                    self.text_changes += 1;
                    self.tool_note = None;
                }
            }
            None => self.tool_note = Some(NOT_WELL_FORMED),
        }
    }

    /// The text Copy all puts on the clipboard for the view on show.
    fn copy_text(&self) -> Option<String> {
        match self.mode {
            Mode::Text => self.editor.as_ref().map(|e| e.text().to_owned()),
            Mode::Rendered => self.rendered.as_ref().map(|e| e.text().to_owned()),
            Mode::Hex => {
                let bytes = self.hex_view_bytes();
                let part = &bytes[..bytes.len().min(COPY_HEX_BYTES)];
                Some(
                    hex_rows(part, 0, part.len().div_ceil(HEX_WIDTH))
                        .iter()
                        .map(|r| format!("{:08x}  {}  {}", r.offset, r.hex, r.ascii))
                        .collect::<Vec<_>>()
                        .join("\n"),
                )
            }
            Mode::Table => Some(
                self.prefs
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .map(|p| format!("{}\t{}\t{}", p.name, p.kind, p.value))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
        }
    }
}

/// A file over the edit cap, read in pages.
struct Paged {
    src: DeviceHexSource,
    hex: Option<HexView>,
    mode: Mode,
    /// The page the text view shows.
    text_page: u64,
    text: Option<(u64, TextEditor)>,
    /// Why a database shows as hex here (over the copy cap).
    db_note: Option<&'static str>,
}

impl Paged {
    /// Hands the pages that came (or failed) to the hex view.
    fn feed(&mut self) {
        let (pages, failed) = self.src.take_pages();
        if let Some(hex) = self.hex.as_mut() {
            for (page, bytes) in pages {
                hex.page_arrived(page, bytes);
            }
            for page in failed {
                hex.page_failed(page, PAGE_FAILED);
            }
        }
    }

    fn pages(&self) -> u64 {
        self.src.total.map_or(0, |t| t.div_ceil(HEX_PAGE)).max(1)
    }

    /// Moves the text view `by` pages (Previous and Next), kept inside the
    /// file: from a page past a shrunk file's end, back to its last page.
    fn step_text(&mut self, by: i64) {
        let last = self.pages().saturating_sub(1);
        self.text_page = self.text_page.saturating_add_signed(by).min(last);
    }
}

enum State {
    /// Waiting for the device.
    Loading,
    /// The bytes arrived; another file's build still runs.
    Queued(Vec<u8>),
    /// The bytes are being made into views on another thread.
    Building(std::sync::mpsc::Receiver<Built>),
    Failed,
    Ready(Box<Ready>),
    Paged(Box<Paged>),
    /// A SQLite file in the Database view.
    Database(Box<DbState>),
}

/// A SQLite file shown as a database: its copy on the way, there, or
/// failed. The first bytes are kept for "Open as hex".
struct DbState {
    bytes: Vec<u8>,
    truncated: bool,
    phase: DbPhase,
}

enum DbPhase {
    /// `PullDatabase` is to be sent (`sent`), its action seen running
    /// (`armed`), and the copy awaited.
    Copying {
        sent: bool,
        armed: bool,
    },
    Open(Box<OpenDb>),
    /// The copy ended without arriving (failed or cancelled).
    Failed,
}

/// An open Database view; when it goes, its copy is closed (the Files
/// tab sends `CloseDatabase` at its next pass).
struct OpenDb {
    pane: DbPane,
    slot: BuildSlot,
}

impl Drop for OpenDb {
    fn drop(&mut self) {
        self.slot.database_closed(self.pane.local().to_path_buf());
    }
}

/// One open file.
pub struct Viewer {
    /// The device's id (the commands' `id`).
    id: String,
    /// The device's name (the Save dialogs name it) and kind.
    device_name: String,
    device_kind: DeviceKind,
    path: String,
    how: OpenAs,
    /// Where to go once the file is open.
    at: Option<GoTo>,
    state: State,
    /// The tab's build slot.
    slot: BuildSlot,
    /// Set when the viewer goes: its build stops.
    cancel: Arc<AtomicBool>,
    facts: FactsStrip,
    decode: DecodePanel,
    selection: Option<Sel>,
    /// Commands to send at the next pass (the database copy).
    pending: Vec<ToolCommand>,
    pick: Option<Pick>,
    /// The SHA-256 of the file as opened (only when all of it came).
    sha256: Option<String>,
    /// A widget of the viewer had the keyboard after the last pass (an
    /// Escape then only leaves it, it doesn't go back to the list).
    had_keys: bool,
    /// Save, its dialogs and Restore backup….
    save: save::SaveFlow,
    /// Compare with a backup or another file (its picker or its result).
    compare: Option<diffview::Compare>,
    /// Why a Compare ended without a result (shown under the header).
    compare_note: Option<String>,
    /// "Compare with…" was chosen before the file was open (the Files
    /// menu): its picker opens once the file is.
    compare_on_open: bool,
}

impl std::fmt::Debug for Viewer {
    /// No content: the path's length and the state's name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match &self.state {
            State::Loading => "loading",
            State::Queued(_) => "queued",
            State::Building(_) => "building",
            State::Failed => "failed",
            State::Ready(_) => "ready",
            State::Paged(_) => "paged",
            State::Database(_) => "database",
        };
        f.debug_struct("Viewer")
            .field("path_len", &self.path.len())
            .field("state", &state)
            .finish()
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

impl Viewer {
    /// Starts viewing `path`: asks the device for its facts and first bytes.
    pub fn open(
        id: &str,
        path: String,
        how: OpenAs,
        at: Option<GoTo>,
        slot: &BuildSlot,
        out: &mut Vec<Command>,
    ) -> Viewer {
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::ReadFile { path: path.clone() },
        });
        Viewer {
            id: id.to_owned(),
            device_name: String::new(),
            device_kind: DeviceKind::Research,
            facts: FactsStrip::new(path.clone()),
            path,
            how,
            at,
            state: State::Loading,
            slot: slot.clone(),
            cancel: Arc::default(),
            decode: DecodePanel::default(),
            selection: None,
            pending: Vec::new(),
            pick: None,
            sha256: None,
            had_keys: false,
            save: save::SaveFlow::default(),
            compare: None,
            compare_note: None,
            compare_on_open: false,
        }
    }

    /// Where the viewer goes once the file is open (until it went there).
    #[cfg(test)]
    pub fn goto(&self) -> Option<GoTo> {
        self.at
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// How the file was asked to open (the view that fits, or hex).
    #[cfg(test)]
    pub fn opened_as(&self) -> OpenAs {
        self.how
    }

    /// Opens Compare's picker once the file is open (Compare with… in the
    /// Files menus); a file that can't be compared says why instead.
    pub fn compare_when_open(&mut self) {
        self.compare_on_open = true;
    }

    /// Acts on [`Self::compare_when_open`] once the file is open or failed.
    fn compare_if_asked(&mut self, out: &mut Vec<Command>) {
        if !self.compare_on_open {
            return;
        }
        match &self.state {
            State::Ready(_) => {
                self.compare_on_open = false;
                self.open_compare(out);
            }
            State::Paged(_) => {
                self.compare_on_open = false;
                self.compare_note = self.compare_blocked().map(str::to_owned);
            }
            State::Failed => self.compare_on_open = false,
            State::Database(_) => {
                self.compare_on_open = false;
                self.compare_note = self.compare_blocked().map(str::to_owned);
            }
            State::Loading | State::Queued(_) | State::Building(_) => {}
        }
    }

    /// The SHA-256 of the file as opened, when all of it came.
    #[expect(
        dead_code,
        reason = "Save (file viewer Task 17) sends the hash the file was opened with"
    )]
    pub fn opened_sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }

    /// The file's facts and bytes arrived. An answer for another file, or
    /// one that comes after the first, is out of date and ignored.
    pub fn content(&mut self, update: FileContentParts) {
        if self.compare_content(&update.path, &update.bytes, update.truncated) {
            return;
        }
        if update.path != self.path || !matches!(self.state, State::Loading) {
            return;
        }
        let link = update.facts.link_target.is_some();
        let size = if update.truncated {
            update.facts.size
        } else {
            update.bytes.len() as u64
        };
        self.facts.facts = Some(update.facts);
        self.sha256 = update.sha256;
        let sqlite = file_type(&update.bytes) == FileType::Sqlite;
        // A SQLite file opens as a database when asked to open as it fits,
        // isn't a link (the copy refuses links) and can be copied.
        let auto = self.how == OpenAs::Auto
            && self.at.is_none()
            && !self.compare_on_open
            && self.compare.is_none()
            && !link;
        if auto && sqlite && size <= DB_COPY_CAP {
            self.facts.size = if update.truncated {
                Size::MoreThan(EDIT_CAP as u64)
            } else {
                Size::Exact(size)
            };
            self.facts.file_type = Some(FileType::Sqlite);
            self.pending
                .push(ToolCommand::PullDatabase(self.path.clone()));
            self.state = State::Database(Box::new(DbState {
                bytes: update.bytes,
                truncated: update.truncated,
                phase: DbPhase::Copying {
                    sent: false,
                    armed: false,
                },
            }));
            return;
        }
        let db_note = (sqlite && size > DB_COPY_CAP).then_some(OVER_CAP_NOTE);
        self.show_file(update.bytes, update.truncated, db_note);
    }

    /// Opens the bytes that arrived (all of the file, or its first part
    /// when `truncated`) in the views that fit, or in pages.
    fn show_file(&mut self, bytes: Vec<u8>, truncated: bool, db_note: Option<&'static str>) {
        if truncated {
            // The size of a link is never its facts' size: it comes with
            // the pages.
            self.compare_left_too_big(self.facts.facts.as_ref().map_or(0, |f| f.size));
            self.facts.size = Size::MoreThan(EDIT_CAP as u64);
            self.facts.file_type = Some(file_type(&bytes));
            let mut src = DeviceHexSource::new(self.path.clone());
            src.start();
            self.state = State::Paged(Box::new(Paged {
                src,
                hex: None,
                mode: Mode::Hex,
                text_page: 0,
                text: None,
                db_note,
            }));
            return;
        }
        self.facts.size = Size::Exact(bytes.len() as u64);
        self.facts.file_type = Some(file_type(&bytes));
        self.state = State::Queued(bytes);
        self.start();
    }

    /// "Open as hex": the Database view (and its copy) goes and the file
    /// shows as hex; any other view switches to its hex view.
    pub fn open_as_hex(&mut self) {
        match &mut self.state {
            State::Ready(r) if r.modes.contains(&Mode::Hex) => {
                r.mode = Mode::Hex;
                self.selection = None;
            }
            State::Paged(p) => p.mode = Mode::Hex,
            State::Database(_) => {
                let State::Database(db) = std::mem::replace(&mut self.state, State::Loading) else {
                    return;
                };
                let DbState {
                    bytes, truncated, ..
                } = *db;
                self.how = OpenAs::Hex;
                self.show_file(bytes, truncated, None);
            }
            _ => {}
        }
    }

    /// The copy of the database `remote` is at `local`: the Database view
    /// opens on it if this viewer waits for it. Returns whether it was
    /// taken (else the copy is to be closed again).
    pub fn database_copied(&mut self, remote: &str, local: std::path::PathBuf) -> bool {
        if remote != self.path {
            return false;
        }
        let size = self.facts.facts.as_ref().map_or(0, |f| f.size);
        let root = self.device_kind == DeviceKind::Research;
        let slot = self.slot.clone();
        let State::Database(db) = &mut self.state else {
            return false;
        };
        if !matches!(db.phase, DbPhase::Copying { .. }) {
            return false;
        }
        let size = if db.truncated {
            size
        } else {
            db.bytes.len() as u64
        };
        db.phase = DbPhase::Open(Box::new(OpenDb {
            pane: DbPane::open(remote.to_owned(), local, size, root),
            slot,
        }));
        true
    }

    /// Whether the database copy's action runs (the Files tab tells each
    /// pass): once seen running, its end without a copy is a failure.
    pub fn set_db_copying(&mut self, copying: bool) {
        let State::Database(db) = &mut self.state else {
            return;
        };
        if let DbPhase::Copying { sent, armed } = &mut db.phase {
            if !*sent {
                return;
            }
            if *armed && !copying {
                db.phase = DbPhase::Failed;
            } else {
                *armed = true;
            }
        }
    }

    /// The Database view on show.
    #[cfg(test)]
    pub fn database_mut(&mut self) -> Option<&mut DbPane> {
        self.database_mut_for_any()
    }

    /// The Database view on show, whatever its file.
    pub fn database_mut_for_any(&mut self) -> Option<&mut DbPane> {
        match &mut self.state {
            State::Database(db) => match &mut db.phase {
                DbPhase::Open(open) => Some(&mut open.pane),
                _ => None,
            },
            _ => None,
        }
    }

    /// The Database view on show, to read.
    fn db_pane(&self) -> Option<&DbPane> {
        match &self.state {
            State::Database(db) => match &db.phase {
                DbPhase::Open(open) => Some(&open.pane),
                _ => None,
            },
            _ => None,
        }
    }

    fn db_pane_mut(&mut self) -> Option<&mut DbPane> {
        self.database_mut_for_any()
    }

    /// The database is opened again from the device: a fresh browse copy
    /// is asked for, and the view on show (with its copy, which is closed)
    /// goes.
    pub fn reopen_database(&mut self) {
        let State::Database(db) = &mut self.state else {
            return;
        };
        db.phase = DbPhase::Copying {
            sent: false,
            armed: false,
        };
        self.pending
            .push(ToolCommand::PullDatabase(self.path.clone()));
    }

    /// The Database view on show of the device file `path`.
    pub fn database_mut_for(&mut self, path: &str) -> Option<&mut DbPane> {
        if path != self.path {
            return None;
        }
        self.database_mut_for_any()
    }

    /// The edit copy arrived: the Database view of its file swaps to it if
    /// it asked. Returns the copy to close (the view's earlier one, or this
    /// one when not taken).
    pub fn database_edit_copy(&mut self, edit: Box<aemu_core::DbEditCopy>) -> std::path::PathBuf {
        let remote = edit.remote.clone();
        match self.database_mut_for(&remote) {
            Some(db) => db.edit_copy(edit),
            None => edit.paths.work.clone(),
        }
    }

    /// Pages of a paged file arrived (the Files tab checked the path).
    pub fn pages(&mut self, first: u64, bytes: Vec<u8>, total: u64) {
        let State::Paged(p) = &mut self.state else {
            return;
        };
        p.src.arrived(first, &bytes, total);
        self.facts.size = Size::Exact(total);
        if first == 0 {
            self.facts.file_type = Some(file_type(&bytes));
        }
        if p.hex.is_none() {
            let mut hex = HexView::paged(p.src.file(), total);
            if let Some(GoTo::Offset(at)) = self.at.take() {
                hex.jump_to(at, 0);
            }
            p.hex = Some(hex);
        }
        p.feed();
    }

    /// Reading `path` failed (the notice says why): a viewer waiting for
    /// it stops waiting, and the pages on their way show the failure.
    #[cfg(test)]
    pub fn failed(&mut self, path: &str) {
        self.read_failed(path, PAGE_FAILED);
    }

    /// Reading `path` failed for `reason` (the notice says it too): a
    /// viewer waiting for it stops waiting, and the pages on their way show
    /// the failure (the text view's page with `reason`, once).
    pub fn read_failed(&mut self, path: &str, reason: &str) {
        if self.compare_read_failed(path, reason) {
            return;
        }
        if path != self.path {
            return;
        }
        match &mut self.state {
            State::Loading => self.state = State::Failed,
            State::Paged(p) if p.hex.is_none() => self.state = State::Failed,
            State::Paged(p) => {
                p.src.read_failed(reason);
                p.feed();
            }
            _ => {}
        }
    }

    /// The device's properties of a file (the hashes asked here).
    pub fn properties(&mut self, p: &FileProperties) {
        self.facts.properties(p);
    }

    /// Reading the properties of `path` failed.
    pub fn properties_failed(&mut self, path: &str, reason: &str) {
        self.facts.properties_failed(path, reason);
    }

    /// An answer of `SearchFiles`: taken only for this viewer's search.
    pub fn search_update(
        &mut self,
        request: u64,
        matches: &[FileMatch],
        done: Option<&SearchStats>,
    ) {
        let State::Paged(p) = &mut self.state else {
            return;
        };
        let (Some(answer), Some(hex)) = (p.src.search_answer(request, matches, done), &mut p.hex)
        else {
            return;
        };
        match answer {
            SearchAnswer::Hits { hits, done, more } => hex.search_hits(&hits, done, more),
            SearchAnswer::Failed { hits, reason } => {
                hex.search_hits(&hits, false, false);
                hex.search_failed(reason);
            }
        }
    }

    /// An answer of `FileStrings`: taken only for this viewer's list.
    pub fn strings_update(
        &mut self,
        request: u64,
        runs: Vec<StringRun>,
        done: bool,
        more: bool,
        stopped: Option<&'static str>,
    ) {
        let State::Paged(p) = &mut self.state else {
            return;
        };
        let (Some(answer), Some(hex)) = (
            p.src.strings_answer(request, runs, done, more, stopped),
            &mut p.hex,
        ) else {
            return;
        };
        match answer {
            StringsAnswer::Runs { runs, done, more } => hex.strings_arrived(runs, done, more),
            StringsAnswer::Failed { runs, reason } => {
                hex.strings_arrived(runs, false, false);
                hex.strings_failed(reason);
            }
        }
    }

    /// Starts making the views once the tab's build slot is free: up to
    /// 4 MiB is decoded and parsed, not on the thread that draws.
    fn start(&mut self) {
        if !matches!(self.state, State::Queued(_)) {
            return;
        }
        let Some(guard) = self.slot.take() else {
            return;
        };
        let State::Queued(bytes) = std::mem::replace(&mut self.state, State::Loading) else {
            return;
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let path = self.path.clone();
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            let _running = guard.running();
            if let Some(built) = Built::build(&path, bytes, &cancel) {
                let _ = tx.send(built);
            }
        });
        self.state = State::Building(rx);
    }

    /// Takes the views once they are built. Returns whether it is still
    /// waiting for them.
    fn poll(&mut self) -> bool {
        self.start();
        if matches!(self.state, State::Queued(_)) {
            return true;
        }
        let State::Building(rx) = &self.state else {
            return false;
        };
        match rx.try_recv() {
            Ok(built) => {
                let mut ready = Ready::new(&self.path, built);
                self.facts.file_type = Some(ready.file_type);
                if self.how == OpenAs::Hex {
                    ready.mode = Mode::Hex;
                }
                match self.at.take() {
                    Some(GoTo::Line(n)) if ready.modes.contains(&Mode::Text) => {
                        ready.mode = Mode::Text;
                        if let Some(ed) = ready.editor.as_mut() {
                            ed.go_to_line(n);
                        }
                    }
                    Some(GoTo::Offset(at)) => {
                        ready.mode = Mode::Hex;
                        ready.hex.jump_to(at, 0);
                    }
                    _ => {}
                }
                self.state = State::Ready(Box::new(ready));
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => return true,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => self.state = State::Failed,
        }
        false
    }

    /// How the file looks (from its name and first bytes), once open.
    pub fn kind(&self) -> Option<ViewKind> {
        match &self.state {
            State::Ready(r) => Some(r.kind),
            _ => None,
        }
    }

    /// The edits differ from the file as opened (or as last saved).
    pub fn is_dirty(&self) -> bool {
        match &self.state {
            State::Ready(r) => r.is_dirty(),
            _ => false,
        }
    }

    /// The bytes the file would be written as (`None` for a file that
    /// can't be edited here: still loading, failed or paged).
    pub fn current_bytes(&self) -> Option<Result<Vec<u8>, EncodeError>> {
        match &self.state {
            State::Ready(r) => Some(r.current_bytes()),
            _ => None,
        }
    }

    /// A view of the viewer has the keyboard (a hex view): its host keeps
    /// keys off the device. (A focused editor is a focused text field.)
    pub fn has_keys(&self) -> bool {
        let hex = match &self.state {
            State::Ready(r) => r.mode == Mode::Hex && r.hex.has_keys(),
            State::Paged(p) => p.mode == Mode::Hex && p.hex.as_ref().is_some_and(HexView::has_keys),
            _ => false,
        };
        hex || (self.decode.open && self.decode.has_keys())
    }

    /// Gives the keyboard back to the device screen.
    pub fn release_keys(&mut self) {
        match &mut self.state {
            State::Ready(r) => r.hex.release_keys(),
            State::Paged(p) => {
                if let Some(h) = p.hex.as_mut() {
                    h.release_keys();
                }
            }
            _ => {}
        }
        self.decode.release_keys();
    }

    /// A SQLite file (a paged one too: its first bytes say so).
    fn is_sqlite(&self) -> bool {
        self.kind() == Some(ViewKind::Sqlite) || self.facts.file_type == Some(FileType::Sqlite)
    }

    /// "Download…": a file picker for where the file goes.
    pub fn download(&mut self) {
        self.pick = Some(Pick::Download {
            items: vec![DownloadItem {
                path: self.path.clone(),
                folder: false,
            }],
            single: true,
        });
    }

    /// Reads the file's bytes as Latin-1 (every byte a character) for
    /// editing. Refused while there are edits.
    pub fn reopen_latin1(&mut self) {
        let path = self.path.clone();
        if let State::Ready(r) = &mut self.state {
            if r.is_dirty() {
                r.tool_note = Some(EDITS_FIRST);
                return;
            }
            let bytes = std::mem::take(&mut r.bytes);
            **r = Ready::latin1(&path, r.kind, bytes);
            self.selection = None;
        }
    }

    /// Opens the file as it opened at first (the detected encoding, or hex).
    pub fn reopen_detected(&mut self) {
        let path = self.path.clone();
        if let State::Ready(r) = &mut self.state {
            if r.is_dirty() {
                r.tool_note = Some(EDITS_FIRST);
                return;
            }
            let bytes = std::mem::take(&mut r.bytes);
            if let Some(built) = Built::build(&path, bytes, &AtomicBool::new(false)) {
                **r = Ready::new(&path, built);
            }
            self.selection = None;
        }
    }

    /// The bytes of the selection, for Decode.
    fn selection_bytes(&mut self) -> Result<Vec<u8>, &'static str> {
        let sel = self.selection.clone().ok_or(SELECT_FIRST)?;
        let too_long = "Select at most 4 MiB to decode";
        match (&sel, &mut self.state) {
            (Sel::Text(r), State::Ready(rd)) => rd
                .editor
                .as_ref()
                .and_then(|e| e.text().get(r.clone()))
                .map(|s| s.as_bytes().to_vec())
                .ok_or(SELECT_FIRST),
            (Sel::Rendered(r), State::Ready(rd)) => rd
                .rendered
                .as_ref()
                .and_then(|e| e.text().get(r.clone()))
                .map(|s| s.as_bytes().to_vec())
                .ok_or(SELECT_FIRST),
            (Sel::Bytes(r), _) if r.end - r.start > MAX_DECODE_SELECTION => Err(too_long),
            (Sel::Bytes(r), State::Ready(rd)) => {
                let bytes = rd.hex_view_bytes();
                let (a, z) = (r.start as usize, r.end as usize);
                bytes.get(a..z).map(<[u8]>::to_vec).ok_or(SELECT_FIRST)
            }
            (Sel::Bytes(r), State::Paged(p)) => {
                let mut out = Vec::new();
                let mut at = r.start;
                while at < r.end {
                    let page = at / HEX_PAGE;
                    let Some(bytes) = p.src.page(page) else {
                        return Err("Select bytes of the part on show to decode them");
                    };
                    let from = (at - page * HEX_PAGE) as usize;
                    let to = ((r.end - page * HEX_PAGE).min(HEX_PAGE) as usize).min(bytes.len());
                    out.extend_from_slice(bytes.get(from..to).unwrap_or_default());
                    at = (page + 1) * HEX_PAGE;
                }
                Ok(out)
            }
            _ => Err(SELECT_FIRST),
        }
    }

    /// Draws the viewer.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        hl: &Highlighter,
        out: &mut Vec<Command>,
    ) -> ViewerOut {
        let mut vo = ViewerOut::default();
        self.device_kind = device;
        let escape = ui.input(|i| i.key_pressed(Key::Escape));
        let keys_before = self.had_keys || self.has_keys() || ui.ctx().text_edit_focused();
        // A dialog had the keys: Escape closes it, not the viewer.
        let dialog_before = self.save.showing() || self.compare_picking();
        // ⌘S while the viewer has the keyboard is its Save (the window
        // leaves the key here; elsewhere it is the screenshot).
        if keys_before
            && !dialog_before
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, Key::S))
        {
            self.ask_save();
        }
        if self.poll() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(50));
        }
        self.compare_if_asked(out);
        let back_blocked = self.back_blocked();
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!back_blocked, Button::new("Back")).clicked() {
                // Back leaves Compare first.
                if self.compare.is_some() {
                    self.compare = None;
                } else {
                    vo.back = true;
                }
            }
            ui.add(
                Label::new(RichText::new(sanitize_line(&truncate(&self.path, 80), false)).strong())
                    .truncate(),
            );
        });
        if back_blocked {
            small(ui, aemu_core::SAVE_RUNNING);
        }
        if let Some(note) = &self.compare_note {
            small(ui, note);
        }
        match &self.state {
            State::Loading | State::Queued(_) | State::Building(_) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, "Reading the file…");
                });
            }
            State::Failed => muted(ui, "The file couldn't be opened."),
            State::Ready(_) if self.comparing() => self.compare_ui(ui),
            State::Ready(_) => self.ready_ui(ui, id, device, hl, out),
            State::Paged(_) => self.paged_ui(ui, id, device, hl, out),
            State::Database(_) => self.database_ui(ui, id, device, out),
        }
        let mut cmds = self.facts.take_commands();
        if let State::Paged(p) = &mut self.state {
            cmds.extend(p.src.take_commands());
        }
        if !self.pending.is_empty()
            && let State::Database(db) = &mut self.state
            && let DbPhase::Copying { sent, .. } = &mut db.phase
        {
            *sent = true;
        }
        cmds.append(&mut self.pending);
        out.extend(cmds.into_iter().map(|cmd| Command::Tool {
            id: id.to_string(),
            cmd,
        }));
        self.save_dialogs(ui.ctx(), out);
        self.compare_picker_ui(ui.ctx(), out);
        if let State::Database(db) = &mut self.state
            && let DbPhase::Open(open) = &mut db.phase
            && let Some(pick) = open.pane.take_pick()
        {
            self.pick = Some(pick);
        }
        vo.pick = self.pick.take();
        vo.reload = std::mem::take(&mut self.save.reload);
        if escape && !keys_before && !dialog_before && !self.save.showing() {
            if self.compare.is_some() {
                self.compare = None;
            } else {
                vo.back = true;
            }
        }
        self.had_keys = self.has_keys() || ui.ctx().text_edit_focused();
        vo
    }

    /// The "⋯" menu: every item is there; one that can't run says why in
    /// small text under it.
    fn menu(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        let blocked = self.write_blocked();
        let database = matches!(self.state, State::Database(_));
        ui.menu_button("⋯", |ui| {
            if ui.button("Download…").clicked() {
                self.download();
                ui.close();
            }
            let hex_blocked = self.hex_blocked();
            if ui
                .add_enabled(hex_blocked.is_none(), Button::new("Open as hex"))
                .clicked()
            {
                self.open_as_hex();
                ui.close();
            }
            if let Some(reason) = hex_blocked {
                small(ui, reason);
            }
            if database {
                // Compare is the text and hex views'; a database's Restore
                // lists its database backups only.
                if ui.button("Properties").clicked() {
                    self.facts.open();
                    ui.close();
                }
                let restore_blocked = self.restore_blocked();
                if ui
                    .add_enabled(restore_blocked.is_none(), Button::new(save::RESTORE_BACKUP))
                    .clicked()
                {
                    self.open_restore(out);
                    ui.close();
                }
                if let Some(reason) = &restore_blocked {
                    small(ui, reason);
                }
                return;
            }
            let compare_blocked = self.compare_blocked();
            if ui
                .add_enabled(compare_blocked.is_none(), Button::new("Compare with…"))
                .clicked()
            {
                self.open_compare(out);
                ui.close();
            }
            if let Some(reason) = compare_blocked {
                small(ui, reason);
            }
            if ui.button("Properties").clicked() {
                self.facts.open();
                ui.close();
            }
            if ui
                .add_enabled(blocked.is_none(), Button::new(save::RESTORE_BACKUP))
                .clicked()
            {
                self.open_restore(out);
                ui.close();
            }
            if let Some(reason) = &blocked {
                small(ui, reason);
            }
        });
    }

    /// Why "Open as hex" can't be used now, or `None`.
    fn hex_blocked(&self) -> Option<&'static str> {
        match &self.state {
            State::Ready(r) if r.mode == Mode::Hex => Some("Already shown as hex"),
            State::Ready(r) if !r.modes.contains(&Mode::Hex) => Some("This view has no hex"),
            State::Paged(p) if p.mode == Mode::Hex => Some("Already shown as hex"),
            State::Ready(_) | State::Paged(_) | State::Database(_) => None,
            _ => Some("The file isn't open yet"),
        }
    }

    /// Save…, Decode and the "⋯" menu; why Save can't be used, and what
    /// the last save did, as small text under them.
    fn tools_row(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        let mut blocked = None;
        ui.horizontal_wrapped(|ui| {
            blocked = self.save_button(ui);
            self.decode_toggle(ui);
            self.menu(ui, out);
        });
        if let Some(reason) = &blocked {
            small(ui, reason);
        }
        if let Some(note) = self.save_note() {
            small(ui, note);
        }
    }

    fn decode_toggle(&mut self, ui: &mut Ui) {
        if ui.selectable_label(self.decode.open, "Decode").clicked() {
            self.decode.open = !self.decode.open;
        }
    }

    /// The Decode side panel, when open.
    fn decode_ui(&mut self, ui: &mut Ui, id: &str, hl: &Highlighter) {
        if !self.decode.open {
            return;
        }
        let panel_id = Id::unique(("viewer-decode", id));
        let mut run = false;
        egui::Panel::right(panel_id)
            .resizable(true)
            .default_size(280.0)
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt(panel_id.with("scroll"))
                    .show(ui, |ui| {
                        run = self.decode.ui(ui, panel_id, hl);
                    });
            });
        if run {
            let input = self.selection_bytes();
            self.decode.rerun(input);
        }
    }

    fn ready_ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        hl: &Highlighter,
        out: &mut Vec<Command>,
    ) {
        let path = self.path.clone();
        let mut reopen_latin1 = false;
        let mut reopen_detected = false;
        let mut copy = None;
        {
            let State::Ready(r) = &mut self.state else {
                return;
            };
            let before = r.mode;
            ui.horizontal_wrapped(|ui| {
                for m in r.modes.clone() {
                    ui.selectable_value(&mut r.mode, m, m.label());
                }
                ui.separator();
                if r.can_reformat() && r.mode == Mode::Text {
                    if ui.button("Format").clicked() {
                        r.reformat(false);
                    }
                    if ui.button("Minify").clicked() {
                        r.reformat(true);
                    }
                }
                if r.mode == Mode::Text && r.encoding.is_some() {
                    let mut lang = r.lang;
                    egui::ComboBox::from_id_salt(Id::unique(("viewer-lang", id)))
                        .selected_text(lang_label(lang))
                        .show_ui(ui, |ui| {
                            for (l, label) in LANGS {
                                ui.selectable_value(&mut lang, l, label);
                            }
                        });
                    if lang != r.lang {
                        r.lang = lang;
                        if let Some(ed) = r.editor.as_mut() {
                            ed.set_lang(lang);
                        }
                    }
                }
                let label = r.encoding.map_or("Not text", |(e, _)| encoding_label(e));
                ui.menu_button(label, |ui| {
                    let latin1 = matches!(r.encoding, Some((TextEncoding::Latin1, _)));
                    if !latin1 && ui.button("Reopen as Latin-1").clicked() {
                        reopen_latin1 = true;
                        ui.close();
                    }
                    if latin1 && ui.button("Reopen as detected").clicked() {
                        reopen_detected = true;
                        ui.close();
                    }
                    small(ui, "Reopening reads the file again as opened");
                });
                if let Some((_, ending)) = r.encoding {
                    muted(ui, ending_label(ending));
                }
                if ui.button("Copy all").clicked() {
                    copy = r.copy_text();
                }
            });
            if r.mode != before {
                self.selection = None;
            }
        }
        self.tools_row(ui, out);
        let State::Ready(r) = &mut self.state else {
            return;
        };
        if let Some(note) = r.note {
            ui.horizontal_wrapped(|ui| {
                small(ui, note);
                if note == NOT_TEXT && ui.button("Reopen as Latin-1").clicked() {
                    reopen_latin1 = true;
                }
            });
        }
        if r.render_cut && r.mode == Mode::Rendered {
            small(ui, RENDER_CUT);
        }
        if let Some(note) = r.tool_note {
            small(ui, note);
        }
        if let Some(text) = copy {
            ui.ctx().copy_text(text);
        }
        r.sync(&path);
        self.facts.ui(ui, Id::unique(("viewer-facts", id)), device);
        self.decode_ui(ui, id, hl);
        let State::Ready(r) = &mut self.state else {
            return;
        };
        match r.mode {
            Mode::Text => {
                if let Some(ed) = r.editor.as_mut() {
                    let o = ed.show(ui, editor_id(id), hl);
                    if o.changed {
                        r.text_changes += 1;
                    }
                    if let Some(s) = o.selection {
                        self.selection = Some(Sel::Text(s));
                    }
                }
            }
            Mode::Rendered => {
                if let Some(ed) = r.rendered.as_mut() {
                    let o = ed.show(ui, rendered_id(id), hl);
                    if let Some(s) = o.selection {
                        self.selection = Some(Sel::Rendered(s));
                    }
                }
            }
            Mode::Hex => match r.hex.show(ui, hex_id(id), &mut NoSource) {
                Some(HexAction::Selected(s)) => self.selection = Some(Sel::Bytes(s)),
                Some(HexAction::Changed) => r.hex_changes += 1,
                None => {}
            },
            Mode::Table => {
                if r.prefs_cut {
                    small(
                        ui,
                        "The file ends early or isn't well-formed: showing the entries before that",
                    );
                }
                draw_table(ui, r.prefs.as_deref().unwrap_or_default());
            }
        }
        if reopen_latin1 {
            self.reopen_latin1();
        }
        if reopen_detected {
            self.reopen_detected();
        }
    }

    /// A SQLite file: the copy on its way (with Cancel), the Database view,
    /// or why there is none, with "Open as hex".
    fn database_ui(&mut self, ui: &mut Ui, id: &str, device: DeviceKind, out: &mut Vec<Command>) {
        ui.horizontal_wrapped(|ui| self.menu(ui, out));
        self.facts.ui(ui, Id::unique(("viewer-facts", id)), device);
        if let Some(note) = &self.save.note {
            small(ui, note);
        }
        if let Some(package) = &self.save.launch
            && ui.button("Open the app").clicked()
        {
            // Straight out: a command in `pending` would mark a copy sent.
            out.push(Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::App {
                    package: package.clone(),
                    action: aemu_core::AppAction::Launch,
                },
            });
            self.save.launch = None;
        }
        let mut hex = false;
        let mut reopen = false;
        let device_name = self.device_name.clone();
        let device_down = self.save.device_down;
        let State::Database(db) = &mut self.state else {
            return;
        };
        match &mut db.phase {
            DbPhase::Copying { .. } => {
                ui.horizontal_wrapped(|ui| {
                    // A copy that still comes is closed again.
                    hex = ui.button("Cancel").clicked();
                    ui.spinner();
                    muted(ui, "Copying the database…");
                });
                small(ui, "Cancel shows the file as hex.");
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(100));
            }
            DbPhase::Failed => {
                small(ui, COPY_FAILED);
                hex = ui.button("Open as hex").clicked();
            }
            DbPhase::Open(open) => {
                open.pane.set_device(&device_name, device_down);
                open.pane.ui(ui, id, out);
                if open.pane.open_error().is_some() {
                    hex = ui.button("Open as hex").clicked();
                }
                if let Some((note, launch)) = open.pane.take_reopen() {
                    self.save.note = Some(note);
                    self.save.launch = launch;
                    reopen = true;
                }
            }
        }
        if reopen {
            self.reopen_database();
        } else if hex {
            self.open_as_hex();
        }
    }

    fn paged_ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        hl: &Highlighter,
        out: &mut Vec<Command>,
    ) {
        {
            let State::Paged(p) = &mut self.state else {
                return;
            };
            ui.horizontal_wrapped(|ui| {
                for m in [Mode::Hex, Mode::Text] {
                    ui.selectable_value(&mut p.mode, m, m.label());
                }
            });
        }
        self.tools_row(ui, out);
        small(ui, PAGED_NOTE);
        let db_note = match &self.state {
            State::Paged(p) => p.db_note,
            _ => None,
        };
        if let Some(note) = db_note {
            small(ui, note);
        } else if self.is_sqlite() {
            small(ui, SQLITE_NOTE);
        }
        self.facts.ui(ui, Id::unique(("viewer-facts", id)), device);
        self.decode_ui(ui, id, hl);
        let State::Paged(p) = &mut self.state else {
            return;
        };
        match p.mode {
            Mode::Text => {
                let pages = p.pages();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(p.text_page > 0, Button::new("Previous"))
                        .clicked()
                    {
                        p.step_text(-1);
                    }
                    ui.label(format!("Page {} of {pages}", p.text_page + 1));
                    if ui
                        .add_enabled(p.text_page + 1 < pages, Button::new("Next"))
                        .clicked()
                    {
                        p.step_text(1);
                    }
                });
                small(ui, "Each page is 64 KiB, read as UTF-8");
                let page = p.text_page;
                if p.text.as_ref().is_none_or(|(n, _)| *n != page) {
                    match p.src.page(page) {
                        Some(bytes) => {
                            let text = String::from_utf8_lossy(bytes).into_owned();
                            p.text = Some((page, TextEditor::new(text, Lang::Plain, true)));
                        }
                        None => {
                            p.text = None;
                            p.src.want_text_page(page);
                        }
                    }
                }
                let failure = p
                    .src
                    .text_failure(page)
                    .filter(|_| p.text.is_none())
                    .map(|reason| {
                        let width = offset_digits(p.src.total.unwrap_or(0));
                        format!(
                            "Couldn't read bytes at 0x{:0width$x}: {}",
                            page.saturating_mul(HEX_PAGE),
                            sanitize_line(&truncate(reason, 200), false)
                        )
                    });
                match p.text.as_mut() {
                    Some((_, ed)) => {
                        ed.show(ui, page_text_id(id), hl);
                    }
                    None if failure.is_some() => {
                        small(ui, failure.as_deref().unwrap_or_default());
                        if ui.button("Retry").clicked() {
                            p.src.retry_text_page(page);
                        }
                    }
                    None => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            muted(ui, "Reading the page…");
                        });
                        ui.ctx()
                            .request_repaint_after(std::time::Duration::from_millis(100));
                    }
                }
            }
            _ => match p.hex.as_mut() {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        muted(ui, "Reading the first pages…");
                    });
                }
                Some(hex) => {
                    if let Some(HexAction::Selected(s)) = hex.show(ui, hex_id(id), &mut p.src) {
                        self.selection = Some(Sel::Bytes(s));
                    }
                    p.feed();
                }
            },
        }
    }
}

#[cfg(test)]
impl Viewer {
    /// Asks the device for the file's hashes.
    pub fn ask_hashes(&mut self) {
        self.facts.ask_hashes();
    }

    /// Indents the JSON or XML text (one undo step).
    pub fn format(&mut self) {
        if let State::Ready(r) = &mut self.state {
            r.reformat(false);
        }
    }

    /// Minifies the JSON or XML text (one undo step).
    pub fn minify(&mut self) {
        if let State::Ready(r) = &mut self.state {
            r.reformat(true);
        }
    }

    /// The text can be formatted as it is now.
    pub fn can_format(&self) -> bool {
        matches!(&self.state, State::Ready(r) if r.formatted(false).is_some())
    }

    /// Waits for the views of the bytes that arrived.
    pub fn settle(&mut self) {
        let start = std::time::Instant::now();
        while self.poll() {
            assert!(start.elapsed().as_secs() < 20, "the views never came");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    pub fn has_failed(&self) -> bool {
        matches!(self.state, State::Failed)
    }

    pub fn is_building(&self) -> bool {
        matches!(self.state, State::Queued(_) | State::Building(_))
    }

    pub fn mode(&self) -> Option<Mode> {
        match &self.state {
            State::Ready(r) => Some(r.mode),
            State::Paged(p) => Some(p.mode),
            _ => None,
        }
    }

    pub fn modes(&self) -> Vec<Mode> {
        match &self.state {
            State::Ready(r) => r.modes.clone(),
            State::Paged(_) => vec![Mode::Hex, Mode::Text],
            _ => Vec::new(),
        }
    }

    pub fn set_mode(&mut self, mode: Mode) {
        let path = self.path.clone();
        match &mut self.state {
            State::Ready(r) if r.modes.contains(&mode) => {
                r.mode = mode;
                r.sync(&path);
            }
            State::Paged(p) if matches!(mode, Mode::Hex | Mode::Text) => p.mode = mode,
            _ => {}
        }
    }

    /// Shows page `n` in the paged text view.
    pub fn set_text_page(&mut self, n: u64) {
        if let State::Paged(p) = &mut self.state {
            p.text_page = n;
        }
    }

    /// Moves the paged text view `by` pages (Previous and Next), kept
    /// inside the file.
    pub fn step_text_page(&mut self, by: i64) {
        if let State::Paged(p) = &mut self.state {
            p.step_text(by);
        }
    }

    /// The paged text view's Retry.
    pub fn retry_text(&mut self) {
        if let State::Paged(p) = &mut self.state {
            p.src.retry_text_page(p.text_page);
        }
    }

    pub fn note(&self) -> Option<&'static str> {
        match &self.state {
            State::Ready(r) => r.note,
            State::Paged(_) => Some(PAGED_NOTE),
            _ => None,
        }
    }

    /// The text view on show (the rendered XML in Rendered).
    pub fn editor(&self) -> Option<&TextEditor> {
        match &self.state {
            State::Ready(r) if r.mode == Mode::Rendered => r.rendered.as_ref(),
            State::Ready(r) => r.editor.as_ref(),
            State::Paged(p) => p.text.as_ref().map(|(_, e)| e),
            _ => None,
        }
    }

    pub fn hex(&self) -> Option<&HexView> {
        match &self.state {
            State::Ready(r) => Some(&r.hex),
            State::Paged(p) => p.hex.as_ref(),
            _ => None,
        }
    }

    pub fn give_hex_keys(&mut self) {
        match &mut self.state {
            State::Ready(r) => r.hex.give_keys(),
            State::Paged(p) => {
                if let Some(h) = p.hex.as_mut() {
                    h.give_keys();
                }
            }
            _ => {}
        }
    }

    pub fn jump_hex(&mut self, at: u64) {
        if let State::Paged(p) = &mut self.state
            && let Some(h) = p.hex.as_mut()
        {
            h.jump_to(at, 0);
        }
    }

    pub fn encoding(&self) -> Option<(TextEncoding, LineEnding)> {
        match &self.state {
            State::Ready(r) => r.encoding,
            _ => None,
        }
    }

    pub fn copy_text(&self) -> Option<String> {
        match &self.state {
            State::Ready(r) => r.copy_text(),
            _ => None,
        }
    }

    pub fn prefs_cut(&self) -> bool {
        matches!(&self.state, State::Ready(r) if r.prefs_cut)
    }

    pub fn select_text(&mut self, range: Range<usize>) {
        self.selection = Some(Sel::Text(range));
    }

    pub fn decode_with(&mut self, kind: aemu_core::DecodeKind) {
        let input = self.selection_bytes();
        self.decode.run(kind, input);
    }

    pub fn decoded_text(&self) -> Option<String> {
        self.decode.text().map(str::to_owned)
    }

    pub fn text_selection(&self) -> Option<Range<usize>> {
        match &self.selection {
            Some(Sel::Text(r)) => Some(r.clone()),
            _ => None,
        }
    }

    pub fn hashes(&self) -> Option<&aemu_core::Hashes> {
        match &self.facts.hashes {
            facts::HashState::Got(h) => Some(h),
            _ => None,
        }
    }

    pub fn open_facts(&mut self) {
        self.facts.open();
    }

    /// Undoes the newest step of the editable text, as Cmd/Ctrl+Z would.
    #[cfg(test)]
    pub fn undo_text(&mut self) {
        if let State::Ready(r) = &mut self.state
            && let Some(ed) = r.editor.as_mut()
            && ed.undo_step()
        {
            r.text_changes += 1;
        }
    }

    /// Replaces the editable text (one undo step), as typing would.
    pub fn set_text(&mut self, text: &str) {
        if let State::Ready(r) = &mut self.state
            && let Some(ed) = r.editor.as_mut()
        {
            ed.replace_text(text.to_owned());
            r.text_changes += 1;
        }
    }
}

/// The `shared_prefs` table: one row per preference, plain text.
fn draw_table(ui: &mut Ui, prefs: &[PrefEntry]) {
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
    if prefs.len() >= MAX_PREF_ROWS {
        muted(ui, format!("Showing the first {MAX_PREF_ROWS} entries"));
    }
    ScrollArea::both()
        .auto_shrink([false, false])
        .id_salt("viewer-table")
        .show_rows(ui, row_height, prefs.len(), |ui, range| {
            for p in prefs.get(range).unwrap_or_default() {
                let line = format!(
                    "{:<28} {:<8} {}",
                    truncate(&sanitize_line(&p.name, false), 28),
                    p.kind,
                    truncate(
                        &sanitize_line(&p.value.replace('\n', " "), false),
                        CELL_LIMIT
                    )
                );
                ui.add(Label::new(RichText::new(line).monospace()).wrap_mode(TextWrapMode::Extend));
            }
        });
}
