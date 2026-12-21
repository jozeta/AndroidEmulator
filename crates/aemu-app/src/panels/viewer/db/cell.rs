//! One cell in full, under the grid, and its editor. Selecting a cell asks
//! the worker for its whole value by the row's key (`DbRequest::Cell`):
//! text shows in the read-only editor widget (control and direction
//! characters drawn visibly), JSON indented (a "Raw" switch shows the
//! stored text), a BLOB in the hex view, a value over 4 MiB only as its
//! size. Copy as text, hex or Base64 and "Save cell to file…" (the whole
//! value, by the worker, `CellToFile`).
//!
//! The editor (a double-click in edit mode) is on only once the whole value
//! of exactly this cell has arrived (spec, call 8), so a cut value is never
//! written back. A value over 4 MiB can only be replaced from a file (up to
//! 64 MiB) or set to NULL; text that isn't UTF-8 can't be edited as text.
//! Apply sends `GridEdit::Set` by the key. Add row and Delete rows are here
//! too. Every name and value is untrusted: plain text, capped.

use super::editgate::TOO_MANY_CHANGES;
use super::{DbPane, error_line, group_digits, small};
use crate::panels::editor::TextEditor;
use crate::panels::hexview::{HexView, NoSource};
use crate::panels::highlight::Lang;
use crate::pickers::Pick;
use aemu_core::sqlite::{
    CELL_FILE_CAP, DbRequest, EditValue, Editable, FILE_TOO_LARGE, FullValue, GridEdit,
    MAX_CHANGES, MAX_DELETE_ROWS, RowKey, SqlValue,
};
use aemu_core::{HexFile, Highlighter, escape_invisible, pretty_json_checked, sanitize_line};
use egui::{Button, Id, Label, Modal, RichText, ScrollArea, TextEdit, Ui, vec2};
use std::fmt;
use std::path::PathBuf;

/// Why the editor waits.
pub const READING_WHOLE: &str = "Reading the whole value…";
/// Why Text is off for a text value that isn't UTF-8.
pub const NOT_UTF8: &str =
    "This text isn't valid UTF-8; editing it as text would change its bytes.";
/// An Integer that doesn't parse.
pub const NOT_WHOLE: &str = "Not a whole number";
/// A Real that doesn't parse (or isn't finite).
pub const NOT_NUMBER: &str = "Not a number";
/// Hex with an odd count or a character that isn't hex.
pub const NOT_HEX: &str = "Not hex: use pairs of 0\u{2013}9 and a\u{2013}f";
/// From file… without a file.
pub const NO_FILE: &str = "Choose a file first.";
/// Why only From file… and NULL are on for a value over 4 MiB.
pub const TOO_LARGE_EDIT: &str = "Over 4 MiB: replace it from a file or set it to NULL.";
/// A row without a key (a view's, or a key too long to use).
pub const NO_KEY: &str = "This row has no key to find it by, so it can't be read whole or edited.";
/// Copy of a value over 4 MiB.
pub const TOO_LARGE_COPY: &str = "Too large to copy. Save cell to file… writes it whole.";
/// Copy of a NULL.
pub const NULL_COPY: &str = "A NULL has nothing to copy.";
/// Copy as text of a BLOB.
pub const BLOB_TEXT_COPY: &str = "A BLOB has no text; copy it as hex or Base64.";
/// Copy as text of text that isn't UTF-8.
pub const NOT_UTF8_COPY: &str = "This text isn't valid UTF-8; copy it as hex or Base64.";
/// Delete rows with nothing chosen.
pub const NO_ROWS_CHOSEN: &str = "Choose the rows to delete first (click, Shift-click or ⌘-click).";
/// Delete rows over the cap.
pub const TOO_MANY_ROWS: &str = "At most 1 000 rows can be deleted at a time.";
/// The most bytes one Copy takes.
pub const COPY_CAP: usize = 4 << 20;
/// Characters of a name shown.
const NAME_CHARS: usize = 60;
/// The height the value's view gets.
const VIEW_HEIGHT: f32 = 160.0;

/// `n` bytes too large to show: `"BLOB (n bytes): too large to show here.
/// Save cell to file… writes it whole."` (text says Text).
pub fn too_large_text(len: u64, text: bool) -> String {
    let what = if text { "Text" } else { "BLOB" };
    format!(
        "{what} ({} bytes): too large to show here. Save cell to file… writes it whole.",
        group_digits(len)
    )
}

/// Delete rows' question; `table` is the name as shown.
pub fn delete_question(n: usize, table: &str) -> String {
    let rows = if n == 1 { "row" } else { "rows" };
    format!("Delete {n} {rows} from {table}?")
}

/// A name as shown: invisible characters written out, then one plain line.
pub fn shown_name(raw: &str) -> String {
    sanitize_line(&escape_invisible(raw, NAME_CHARS), false)
}

/// The kinds of value the editor offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Text,
    Integer,
    Real,
    Null,
    Hex,
    File,
}

/// In the editor's order.
pub const KINDS: [InputKind; 6] = [
    InputKind::Text,
    InputKind::Integer,
    InputKind::Real,
    InputKind::Null,
    InputKind::Hex,
    InputKind::File,
];

impl InputKind {
    pub fn label(self) -> &'static str {
        match self {
            InputKind::Text => "Text",
            InputKind::Integer => "Integer",
            InputKind::Real => "Real",
            InputKind::Null => "NULL",
            InputKind::Hex => "BLOB (hex)",
            InputKind::File => "From file… (up to 64 MiB)",
        }
    }
}

/// What the editor holds. `Debug` shows lengths only.
#[derive(Clone, PartialEq)]
pub enum CellInput {
    Text(String),
    Integer(String),
    Real(String),
    Null,
    Hex(String),
    File(PathBuf),
}

impl fmt::Debug for CellInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CellInput::Text(s) => write!(f, "Text {{ len: {} }}", s.len()),
            CellInput::Integer(s) => write!(f, "Integer {{ len: {} }}", s.len()),
            CellInput::Real(s) => write!(f, "Real {{ len: {} }}", s.len()),
            CellInput::Null => f.write_str("Null"),
            CellInput::Hex(s) => write!(f, "Hex {{ len: {} }}", s.len()),
            CellInput::File(p) => write!(f, "File {{ path_len: {} }}", p.as_os_str().len()),
        }
    }
}

impl CellInput {
    pub fn kind(&self) -> InputKind {
        match self {
            CellInput::Text(_) => InputKind::Text,
            CellInput::Integer(_) => InputKind::Integer,
            CellInput::Real(_) => InputKind::Real,
            CellInput::Null => InputKind::Null,
            CellInput::Hex(_) => InputKind::Hex,
            CellInput::File(_) => InputKind::File,
        }
    }

    /// The value to write, or why the input isn't one.
    pub fn to_edit_value(&self) -> Result<EditValue, String> {
        let value = match self {
            CellInput::Text(s) => SqlValue::Text(s.clone()),
            CellInput::Integer(s) => {
                SqlValue::Int(s.trim().parse::<i64>().map_err(|_| NOT_WHOLE.to_owned())?)
            }
            CellInput::Real(s) => match s.trim().parse::<f64>() {
                Ok(x) if x.is_finite() => SqlValue::Real(x),
                _ => return Err(NOT_NUMBER.into()),
            },
            CellInput::Null => SqlValue::Null,
            CellInput::Hex(s) => SqlValue::Blob(parse_hex(s).ok_or_else(|| NOT_HEX.to_owned())?),
            CellInput::File(p) if p.as_os_str().is_empty() => return Err(NO_FILE.into()),
            CellInput::File(p) => return Ok(EditValue::FromFile(p.clone())),
        };
        Ok(EditValue::Value(value))
    }
}

/// Pairs of hex digits, spaces and line breaks between them ignored.
pub fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| (b as char).to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<_>>()?;
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = digits.as_chunks::<2>();
    Some(pairs.iter().map(|[hi, lo]| hi << 4 | lo).collect())
}

/// `bytes` as lower-case hex pairs with a space between.
pub fn hex_spaced(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}

/// `bytes` in standard Base64 with padding.
pub fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The forms Copy offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyAs {
    Text,
    Hex,
    Base64,
}

impl CopyAs {
    fn label(self) -> &'static str {
        match self {
            CopyAs::Text => "Copy text",
            CopyAs::Hex => "Copy hex",
            CopyAs::Base64 => "Copy Base64",
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Full encodings and JSON checks done on this thread (tests count
    /// the work a frame does).
    static WORK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
pub fn reset_work_counts() {
    WORK.with(|w| w.set((0, 0)));
}

/// The encodings and the JSON checks counted since the reset.
#[cfg(test)]
pub fn work_counts() -> (usize, usize) {
    WORK.with(std::cell::Cell::get)
}

fn count_encode() {
    #[cfg(test)]
    WORK.with(|w| w.set((w.get().0 + 1, w.get().1)));
}

fn count_parse() {
    #[cfg(test)]
    WORK.with(|w| w.set((w.get().0, w.get().1 + 1)));
}

/// Whether `value` can be copied as `form`, or why not, decided from its
/// kind and length alone (nothing is encoded). `utf8`: text is UTF-8.
pub fn copy_allowed(value: &FullValue, form: CopyAs, utf8: bool) -> Result<(), &'static str> {
    let len = match value {
        FullValue::TooLarge { .. } => return Err(TOO_LARGE_COPY),
        FullValue::Null => return Err(NULL_COPY),
        FullValue::Int(_) | FullValue::Real(_) => 0,
        FullValue::Text(t) => t.len(),
        FullValue::Blob(b) => b.len(),
    };
    if len > COPY_CAP {
        return Err(TOO_LARGE_COPY);
    }
    match (form, value) {
        (CopyAs::Text, FullValue::Blob(_)) => Err(BLOB_TEXT_COPY),
        (CopyAs::Text, FullValue::Text(_)) if !utf8 => Err(NOT_UTF8_COPY),
        _ => Ok(()),
    }
}

/// The value copied as `form` (at most 4 MiB of value), or why not.
pub fn copy_value(value: &FullValue, form: CopyAs) -> Result<String, &'static str> {
    count_encode();
    let number;
    let bytes: &[u8] = match value {
        FullValue::TooLarge { .. } => return Err(TOO_LARGE_COPY),
        FullValue::Null => return Err(NULL_COPY),
        FullValue::Int(n) => {
            number = n.to_string();
            number.as_bytes()
        }
        FullValue::Real(x) => {
            number = x.to_string();
            number.as_bytes()
        }
        FullValue::Text(t) => t,
        FullValue::Blob(b) => b,
    };
    if bytes.len() > COPY_CAP {
        return Err(TOO_LARGE_COPY);
    }
    match form {
        CopyAs::Text => match value {
            FullValue::Blob(_) => Err(BLOB_TEXT_COPY),
            _ => std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| NOT_UTF8_COPY),
        },
        CopyAs::Hex => Ok(hex_spaced(bytes)),
        CopyAs::Base64 => Ok(base64(bytes)),
    }
}

/// Which kinds the editor offers for `value`, each with why it is off.
pub fn allowed_kinds(value: &FullValue) -> Vec<(InputKind, Result<(), &'static str>)> {
    KINDS
        .iter()
        .map(|&k| {
            let ok = match (value, k) {
                (FullValue::TooLarge { .. }, InputKind::Null | InputKind::File) => Ok(()),
                (FullValue::TooLarge { .. }, _) => Err(TOO_LARGE_EDIT),
                (FullValue::Text(t), InputKind::Text) if std::str::from_utf8(t).is_err() => {
                    Err(NOT_UTF8)
                }
                _ => Ok(()),
            };
            (k, ok)
        })
        .collect()
}

/// What the editor starts with for `value`.
pub fn initial_input(value: &FullValue) -> CellInput {
    match value {
        FullValue::Null => CellInput::Null,
        FullValue::Int(n) => CellInput::Integer(n.to_string()),
        FullValue::Real(x) => CellInput::Real(x.to_string()),
        FullValue::Text(t) => match std::str::from_utf8(t) {
            Ok(s) => CellInput::Text(s.to_owned()),
            Err(_) => CellInput::Hex(hex_spaced(t)),
        },
        FullValue::Blob(b) => CellInput::Hex(hex_spaced(b)),
        FullValue::TooLarge { .. } => CellInput::File(PathBuf::new()),
    }
}

/// How the value shows.
enum ValueView {
    Text(Box<TextEditor>),
    Hex(Box<HexView>),
}

/// The selected cell: its table, row key and column (exact names), and
/// its whole value once read. `Debug` shows lengths only.
pub struct CellDetail {
    pub table: String,
    pub key: RowKey,
    pub column: String,
    pub value: Option<FullValue>,
    /// The `Cell` request awaited.
    pub ticket: Option<u64>,
    /// Why the value couldn't be read.
    pub error: Option<String>,
    /// Said under it: a copy, a save to file.
    pub note: Option<String>,
    raw: bool,
    view: Option<ValueView>,
    /// Worked out once when the value arrives, never per frame: the value
    /// indented when it is JSON text, and whether text is UTF-8.
    pretty: Option<String>,
    utf8: bool,
}

impl fmt::Debug for CellDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CellDetail")
            .field("table_len", &self.table.len())
            .field("key", &self.key)
            .field("column_len", &self.column.len())
            .field("value", &self.value)
            .field("ticket", &self.ticket)
            .field("raw", &self.raw)
            .finish_non_exhaustive()
    }
}

impl CellDetail {
    fn new(table: String, key: RowKey, column: String) -> CellDetail {
        CellDetail {
            table,
            key,
            column,
            value: None,
            ticket: None,
            error: None,
            note: None,
            raw: false,
            view: None,
            pretty: None,
            utf8: true,
        }
    }

    fn is(&self, table: &str, key: &RowKey, column: &str) -> bool {
        self.table == table && self.key == *key && self.column == column
    }

    fn set_value(&mut self, value: FullValue) {
        (self.pretty, self.utf8) = match &value {
            FullValue::Text(t) => match std::str::from_utf8(t) {
                Ok(text) => {
                    count_parse();
                    (pretty_json_checked(text), true)
                }
                Err(_) => (None, false),
            },
            _ => (None, true),
        };
        self.value = Some(value);
        self.error = None;
        self.build_view();
    }

    /// The text shown for a text or number value: JSON indented unless
    /// Raw is on; text that isn't UTF-8 with replacement characters.
    pub fn shown_text(&self) -> Option<String> {
        match self.value.as_ref()? {
            FullValue::Text(t) => {
                let text = String::from_utf8_lossy(t);
                Some(match self.json() {
                    Some(pretty) if !self.raw => pretty.to_owned(),
                    _ => text.into_owned(),
                })
            }
            FullValue::Int(n) => Some(n.to_string()),
            FullValue::Real(x) => Some(x.to_string()),
            _ => None,
        }
    }

    /// The value indented, when it is JSON text (kept from its arrival).
    fn json(&self) -> Option<&str> {
        self.pretty.as_deref()
    }

    /// "Raw": the stored text instead of the indented JSON.
    pub fn set_raw(&mut self, raw: bool) {
        if self.raw != raw {
            self.raw = raw;
            self.build_view();
        }
    }

    /// Whether the hex view (a BLOB's) can be edited; `None` without one.
    #[cfg(test)]
    pub fn hex_editable(&self) -> Option<bool> {
        match &self.view {
            Some(ValueView::Hex(h)) => Some(h.is_editable()),
            _ => None,
        }
    }

    fn build_view(&mut self) {
        self.view = match &self.value {
            Some(FullValue::Text(_)) => {
                let lang = if !self.raw && self.json().is_some() {
                    Lang::Json
                } else {
                    Lang::Plain
                };
                let text = self.shown_text().unwrap_or_default();
                Some(ValueView::Text(Box::new(TextEditor::new(text, lang, true))))
            }
            Some(FullValue::Blob(b)) => Some(ValueView::Hex(Box::new(HexView::in_memory(
                HexFile::Device {
                    path: String::new(),
                },
                b.clone(),
            )))),
            _ => None,
        };
    }
}

/// The cell editor's state: the kind chosen and what was typed.
pub struct CellEditor {
    kind: InputKind,
    /// Text and hex.
    body: TextEditor,
    /// An integer or a real.
    line: String,
    file: Option<PathBuf>,
    /// Set from the value once it arrived.
    started: bool,
    pub error: Option<String>,
}

impl fmt::Debug for CellEditor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CellEditor")
            .field("kind", &self.kind)
            .field("body_len", &self.body.text().len())
            .field("line_len", &self.line.len())
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

impl CellEditor {
    fn new() -> CellEditor {
        CellEditor {
            kind: InputKind::Null,
            body: TextEditor::new(String::new(), Lang::Plain, false),
            line: String::new(),
            file: None,
            started: false,
            error: None,
        }
    }

    fn set_input(&mut self, input: CellInput) {
        self.kind = input.kind();
        match input {
            CellInput::Text(s) | CellInput::Hex(s) => {
                self.body = TextEditor::new(s, Lang::Plain, false);
            }
            CellInput::Integer(s) | CellInput::Real(s) => self.line = s,
            CellInput::Null => {}
            CellInput::File(p) => self.file = (!p.as_os_str().is_empty()).then_some(p),
        }
        self.error = None;
    }

    fn input(&self) -> CellInput {
        match self.kind {
            InputKind::Text => CellInput::Text(self.body.text().to_owned()),
            InputKind::Hex => CellInput::Hex(self.body.text().to_owned()),
            InputKind::Integer => CellInput::Integer(self.line.clone()),
            InputKind::Real => CellInput::Real(self.line.clone()),
            InputKind::Null => CellInput::Null,
            InputKind::File => CellInput::File(self.file.clone().unwrap_or_default()),
        }
    }

    /// Switches to `kind`, carrying the typed value over where it fits
    /// (text and hex into each other, a number into the line).
    fn switch(&mut self, kind: InputKind) {
        if kind == self.kind {
            return;
        }
        let text = self.body.text().to_owned();
        let body = match (self.kind, kind) {
            (InputKind::Text, InputKind::Hex) => Some(hex_spaced(text.as_bytes())),
            (InputKind::Hex, InputKind::Text) => parse_hex(&text)
                .and_then(|b| String::from_utf8(b).ok())
                .or(Some(String::new())),
            (InputKind::Integer | InputKind::Real, InputKind::Text) => Some(self.line.clone()),
            (_, InputKind::Text | InputKind::Hex) => Some(String::new()),
            _ => None,
        };
        if let Some(body) = body {
            self.body = TextEditor::new(body, Lang::Plain, false);
        }
        if matches!(kind, InputKind::Integer | InputKind::Real)
            && matches!(self.kind, InputKind::Text)
            && text.len() <= 64
        {
            self.line = text.trim().to_owned();
        }
        self.kind = kind;
        self.error = None;
    }
}

/// One field of the Add row form: the column (exact and shown), the kind
/// and the typed text (blank: the column's default).
struct AddField {
    raw: String,
    shown: String,
    kind: InputKind,
    text: String,
}

/// The Add row form.
pub struct AddForm {
    table: String,
    fields: Vec<AddField>,
    error: Option<String>,
}

impl fmt::Debug for AddForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddForm")
            .field("table_len", &self.table.len())
            .field("fields", &self.fields.len())
            .finish_non_exhaustive()
    }
}

/// The kinds a new row's field takes (a file only through the editor).
const ADD_KINDS: [InputKind; 5] = [
    InputKind::Text,
    InputKind::Integer,
    InputKind::Real,
    InputKind::Null,
    InputKind::Hex,
];

impl AddForm {
    /// The values to insert: blank fields (other than NULL) are left to
    /// their default.
    fn values(&self) -> Result<Vec<(String, EditValue)>, String> {
        let mut out = Vec::new();
        for f in &self.fields {
            if f.kind != InputKind::Null && f.text.is_empty() {
                continue;
            }
            let input = match f.kind {
                InputKind::Text => CellInput::Text(f.text.clone()),
                InputKind::Integer => CellInput::Integer(f.text.clone()),
                InputKind::Real => CellInput::Real(f.text.clone()),
                InputKind::Hex => CellInput::Hex(f.text.clone()),
                _ => CellInput::Null,
            };
            let value = input
                .to_edit_value()
                .map_err(|e| format!("{}: {e}", f.shown))?;
            out.push((f.raw.clone(), value));
        }
        Ok(out)
    }
}

/// The Delete rows question: the table, the keys and what it says.
pub struct DeleteAsk {
    table: String,
    keys: Vec<RowKey>,
    question: String,
}

impl fmt::Debug for DeleteAsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeleteAsk")
            .field("table_len", &self.table.len())
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// What a picked file is for. `Debug` shows lengths only.
#[derive(Clone, PartialEq)]
pub enum FileFor {
    /// "Save cell to file…" of this cell.
    SaveCell {
        table: String,
        key: RowKey,
        column: String,
    },
    /// The editor's "From file…".
    Editor,
}

impl fmt::Debug for FileFor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileFor::SaveCell { table, key, column } => f
                .debug_struct("SaveCell")
                .field("table_len", &table.len())
                .field("key", key)
                .field("column_len", &column.len())
                .finish(),
            FileFor::Editor => f.write_str("Editor"),
        }
    }
}

impl DbPane {
    /// The selected cell, when one is.
    #[cfg(test)]
    pub fn cell(&self) -> Option<&CellDetail> {
        self.cell.as_ref()
    }

    #[cfg(test)]
    pub fn cell_mut(&mut self) -> Option<&mut CellDetail> {
        self.cell.as_mut()
    }

    /// The table on show's exact name, the row's key and the column's
    /// exact name of the cell at (`row`, `col`) of the page.
    fn cell_at(&self, row: usize, col: usize) -> Option<(String, Option<RowKey>, String)> {
        let data = self.rows.data.as_ref()?;
        let table = self.rows.table.clone()?;
        let column = data.raw_columns.get(col)?.clone();
        let key = data.keys.get(row)?.clone();
        Some((table, key, column))
    }

    /// Selects the cell at (`row`, `col`) of the page: its whole value is
    /// read by the row's key (once per cell).
    pub fn select_cell(&mut self, row: usize, col: usize) {
        let Some((table, key, column)) = self.cell_at(row, col) else {
            return;
        };
        let Some(key) = key else {
            let mut detail = CellDetail::new(table, RowKey::Rowid(0), column);
            detail.error = Some(NO_KEY.into());
            self.cell = Some(detail);
            self.editor = None;
            return;
        };
        if self
            .cell
            .as_ref()
            .is_some_and(|c| c.is(&table, &key, &column) && c.error.is_none())
        {
            return;
        }
        self.cell = Some(CellDetail::new(table, key, column));
        self.editor = None;
        self.read_cell();
    }

    /// Asks for the selected cell's whole value (again).
    pub(super) fn read_cell(&mut self) {
        let Some((table, key, column)) = self
            .cell
            .as_ref()
            .map(|c| (c.table.clone(), c.key.clone(), c.column.clone()))
        else {
            return;
        };
        let ticket = self.next_ticket();
        self.send(DbRequest::Cell {
            ticket,
            table,
            key,
            column,
        });
        if let Some(c) = self.cell.as_mut() {
            c.ticket = Some(ticket);
            c.value = None;
            c.view = None;
            c.error = None;
        }
        if let Some(e) = self.editor.as_mut() {
            e.started = false;
        }
    }

    /// The answer to a `Cell` request.
    pub(super) fn cell_arrived(&mut self, ticket: u64, answer: Result<FullValue, String>) {
        let Some(c) = self.cell.as_mut().filter(|c| c.ticket == Some(ticket)) else {
            return;
        };
        c.ticket = None;
        match answer {
            Ok(value) => {
                c.set_value(value.clone());
                if let Some(e) = self.editor.as_mut() {
                    e.set_input(initial_input(&value));
                    // A kind that is off (text that isn't UTF-8) isn't kept.
                    if allowed_kinds(&value)
                        .iter()
                        .any(|(k, ok)| *k == e.kind && ok.is_err())
                    {
                        e.set_input(CellInput::Hex(String::new()));
                    }
                    e.started = true;
                }
            }
            Err(e) => c.error = Some(e),
        }
    }

    /// A double-click on the cell at (`row`, `col`): browsing, the first
    /// edit asks; editing, the editor opens on it.
    pub fn edit_cell(&mut self, row: usize, col: usize) {
        self.select_cell(row, col);
        if !self.edit.is_editing() {
            self.request_edit();
            return;
        }
        let mut editor = CellEditor::new();
        if let Some(value) = self.cell.as_ref().and_then(|c| c.value.clone()) {
            editor.set_input(initial_input(&value));
            editor.started = true;
        }
        self.editor = Some(editor);
    }

    /// Whether the edits allowed right now (edit mode, the copy known, under
    /// the change cap, no change on its way), or why not.
    pub fn edit_allowed(&self) -> Result<(), String> {
        use super::editgate::{CHANGE_RUNNING, COPY_UNKNOWN, COPYING_NOW, EditState};
        match &self.edit {
            EditState::Editing(_) => {}
            EditState::Browse { block: Some(why) } => return Err((*why).to_owned()),
            EditState::Copying { .. } => return Err(COPYING_NOW.into()),
            _ => return Err(aemu_core::sqlite::BROWSE_ONLY.into()),
        }
        if self.copy_unknown.is_some() {
            return Err(COPY_UNKNOWN.into());
        }
        if self.changes.len() >= MAX_CHANGES {
            return Err(TOO_MANY_CHANGES.into());
        }
        if self.change_wait.is_some() || self.fk_wait.is_some() {
            return Err(CHANGE_RUNNING.into());
        }
        if self.undo_wait.is_some() {
            return Err(super::changes::UNDO_RUNNING.into());
        }
        if self.save.busy() {
            return Err(aemu_core::SAVE_RUNNING.into());
        }
        if self.save.stage.is_some() {
            return Err(super::savedlg::CLOSE_SAVE_DIALOG.into());
        }
        Ok(())
    }

    /// Whether the table on show can be edited, or why not.
    fn table_editable(&self) -> Result<(), String> {
        let raw = self.rows.table.as_ref().ok_or("Open a table first.")?;
        let obj = self
            .schema()
            .iter()
            .find(|o| o.raw == *raw)
            .ok_or("Open a table first.")?;
        match &obj.edit {
            Editable::ReadOnly(why) => Err(sanitize_line(why, false)),
            _ => Ok(()),
        }
    }

    /// Whether Apply may be pressed, or why not.
    pub fn editor_ready(&self) -> Result<(), String> {
        if self.editor.is_none() {
            return Err("No cell is being edited.".into());
        }
        self.edit_allowed()?;
        self.table_editable()?;
        let cell = self.cell.as_ref().ok_or("No cell is being edited.")?;
        if let Some(e) = &cell.error {
            return Err(sanitize_line(e, false));
        }
        if cell.value.is_none() || !self.editor.as_ref().is_some_and(|e| e.started) {
            return Err(READING_WHOLE.into());
        }
        Ok(())
    }

    /// The kinds the editor offers for the value read (none before it).
    pub fn editor_kinds(&self) -> Vec<(InputKind, Result<(), &'static str>)> {
        match self.cell.as_ref().and_then(|c| c.value.as_ref()) {
            Some(v) if self.editor.is_some() => allowed_kinds(v),
            _ => Vec::new(),
        }
    }

    /// The kind the editor has chosen.
    #[cfg(test)]
    pub fn editor_kind(&self) -> Option<InputKind> {
        self.editor.as_ref().map(|e| e.kind)
    }

    /// Puts `input` in the editor (a test's typing).
    #[cfg(test)]
    pub fn editor_input(&mut self, input: CellInput) {
        if let Some(e) = self.editor.as_mut() {
            e.set_input(input);
        }
    }

    /// Apply: writes the editor's value into the cell by its key.
    pub fn apply_editor(&mut self) {
        if let Err(why) = self.editor_ready() {
            if let Some(e) = self.editor.as_mut() {
                e.error = Some(why);
            }
            return;
        }
        let (Some(editor), Some(cell)) = (self.editor.as_ref(), self.cell.as_ref()) else {
            return;
        };
        let kind_ok = cell
            .value
            .as_ref()
            .map(allowed_kinds)
            .unwrap_or_default()
            .into_iter()
            .find(|(k, _)| *k == editor.kind)
            .map_or(Err("Choose a kind of value."), |(_, ok)| ok);
        let value = match kind_ok
            .map_err(str::to_owned)
            .and_then(|()| editor.input().to_edit_value())
        {
            Ok(v) => v,
            Err(e) => {
                if let Some(ed) = self.editor.as_mut() {
                    ed.error = Some(e);
                }
                return;
            }
        };
        let edit = GridEdit::Set {
            table: cell.table.clone(),
            key: cell.key.clone(),
            column: cell.column.clone(),
            value,
        };
        self.send_edit(edit);
    }

    /// Sends a grid edit.
    fn send_edit(&mut self, edit: GridEdit) {
        let ticket = self.next_ticket();
        self.send(DbRequest::Apply { ticket, edit });
        self.change_wait = Some(ticket);
        self.edit_error = None;
    }

    /// A file was chosen (or not) in the picker this pane asked for.
    pub fn file_chosen(&mut self, path: Option<PathBuf>) {
        let Some(what) = self.file_for.take() else {
            return;
        };
        let Some(path) = path else {
            return;
        };
        match what {
            FileFor::SaveCell { table, key, column } => {
                let ticket = self.next_ticket();
                self.send(DbRequest::CellToFile {
                    ticket,
                    table,
                    key,
                    column,
                    dest: path,
                });
                self.cell_file_wait = Some(ticket);
                if let Some(c) = self.cell.as_mut() {
                    c.note = Some("Saving the cell…".into());
                }
            }
            FileFor::Editor => {
                let Some(e) = self.editor.as_mut() else {
                    return;
                };
                e.kind = InputKind::File;
                match std::fs::metadata(&path) {
                    Ok(m) if !m.is_file() => e.error = Some("Choose a plain file.".into()),
                    Ok(m) if m.len() > CELL_FILE_CAP as u64 => {
                        e.error = Some(FILE_TOO_LARGE.into());
                    }
                    Ok(_) => {
                        e.file = Some(path);
                        e.error = None;
                    }
                    Err(err) => e.error = Some(format!("Couldn't read the file: {err}")),
                }
            }
        }
    }

    /// "Save cell to file…": the save picker, then the worker writes it.
    fn save_cell_to_file(&mut self) {
        let Some(c) = self.cell.as_ref() else {
            return;
        };
        let text = matches!(
            c.value,
            Some(FullValue::Text(_) | FullValue::TooLarge { text: true, .. })
        );
        let name = format!("{}.{}", c.column, if text { "txt" } else { "bin" });
        self.file_for = Some(FileFor::SaveCell {
            table: c.table.clone(),
            key: c.key.clone(),
            column: c.column.clone(),
        });
        self.pick = Some(Pick::DbCellSave { name });
    }

    /// The answer of `CellToFile`.
    pub(super) fn cell_saved(&mut self, answer: Result<u64, String>) {
        self.cell_file_wait = None;
        if let Some(c) = self.cell.as_mut() {
            c.note = Some(match answer {
                Ok(n) => format!("Saved the cell ({} bytes).", group_digits(n)),
                Err(e) => format!("Couldn't save the cell: {}", sanitize_line(&e, false)),
            });
        }
    }

    /// Add row: browsing, it asks first; editing, the form opens with a
    /// field per column of the table on show.
    pub fn add_row(&mut self) {
        if !self.edit.is_editing() {
            self.request_edit();
            return;
        }
        if let Err(e) = self.edit_allowed().and_then(|()| self.table_editable()) {
            self.edit_error = Some(e);
            return;
        }
        let (Some(table), Some(data)) = (self.rows.table.clone(), self.rows.data.as_ref()) else {
            return;
        };
        let fields = data
            .raw_columns
            .iter()
            .map(|raw| AddField {
                raw: raw.clone(),
                shown: shown_name(raw),
                kind: InputKind::Text,
                text: String::new(),
            })
            .collect();
        self.add_form = Some(AddForm {
            table,
            fields,
            error: None,
        });
    }

    #[cfg(test)]
    pub fn set_add_field(&mut self, i: usize, text: &str) {
        if let Some(f) = self.add_form.as_mut().and_then(|a| a.fields.get_mut(i)) {
            f.text = text.to_owned();
        }
    }

    /// The Add row form's answer: Add sends the insert.
    pub fn answer_add(&mut self, add: bool) {
        if !add {
            self.add_form = None;
            return;
        }
        let allowed = self.edit_allowed();
        let Some(form) = self.add_form.as_mut() else {
            return;
        };
        let values = match allowed.and_then(|()| form.values()) {
            Ok(v) => v,
            Err(e) => {
                form.error = Some(e);
                return;
            }
        };
        let table = form.table.clone();
        self.add_form = None;
        self.send_edit(GridEdit::Insert { table, values });
    }

    /// The rows chosen in the grid, as keys; or why they can't be deleted.
    fn chosen_keys(&self) -> Result<Vec<RowKey>, &'static str> {
        let data = self.rows.data.as_ref().ok_or(NO_ROWS_CHOSEN)?;
        let mut rows: Vec<usize> = self.nav.selection().iter().copied().collect();
        if rows.is_empty() {
            rows.extend(self.nav.selected);
        }
        if rows.is_empty() {
            return Err(NO_ROWS_CHOSEN);
        }
        if rows.len() > MAX_DELETE_ROWS {
            return Err(TOO_MANY_ROWS);
        }
        rows.iter()
            .map(|r| data.keys.get(*r).cloned().flatten().ok_or(NO_KEY))
            .collect()
    }

    /// Delete rows: browsing, it asks first; editing, it asks to delete the
    /// chosen rows.
    pub fn ask_delete(&mut self) {
        if !self.edit.is_editing() {
            self.request_edit();
            return;
        }
        let checked = self
            .edit_allowed()
            .and_then(|()| self.table_editable())
            .and_then(|()| self.chosen_keys().map_err(str::to_owned));
        let keys = match checked {
            Ok(k) => k,
            Err(e) => {
                self.edit_error = Some(e);
                return;
            }
        };
        let Some(table) = self.rows.table.clone() else {
            return;
        };
        let question = delete_question(keys.len(), &shown_name(&table));
        self.delete_ask = Some(DeleteAsk {
            table,
            keys,
            question,
        });
    }

    /// The Delete rows answer.
    pub fn answer_delete(&mut self, delete: bool) {
        let Some(ask) = self.delete_ask.take() else {
            return;
        };
        if !delete {
            return;
        }
        if let Err(e) = self.edit_allowed() {
            self.edit_error = Some(e);
            return;
        }
        self.cell = None;
        self.editor = None;
        self.send_edit(GridEdit::Delete {
            table: ask.table,
            keys: ask.keys,
        });
    }

    /// The edits' buttons under the grid: Add row and Delete rows, each
    /// with why it is off as small text.
    pub(super) fn edit_buttons_ui(&mut self, ui: &mut Ui) {
        use super::editgate::EditState;
        let browse_block = match &self.edit {
            EditState::Browse { block } => Some(*block),
            _ => None,
        };
        let (add_ok, delete_ok) = match browse_block {
            // Browsing, an edit asks first.
            Some(None) => (Ok(()), Ok(())),
            Some(Some(why)) => (Err(why.to_owned()), Err(why.to_owned())),
            None => {
                let base = self.edit_allowed().and_then(|()| self.table_editable());
                let delete = base
                    .clone()
                    .and_then(|()| self.chosen_keys().map(drop).map_err(str::to_owned));
                (base, delete)
            }
        };
        let mut add = false;
        let mut delete = false;
        ui.horizontal_wrapped(|ui| {
            add = ui
                .add_enabled(add_ok.is_ok(), Button::new("Add row"))
                .clicked();
            delete = ui
                .add_enabled(delete_ok.is_ok(), Button::new("Delete rows"))
                .clicked();
        });
        match (&add_ok, &delete_ok) {
            (Err(a), Err(d)) if a == d => small(ui, a),
            (Err(a), Err(d)) => {
                small(ui, &format!("Add row: {a}"));
                small(ui, &format!("Delete rows: {d}"));
            }
            (Err(a), Ok(())) => small(ui, &format!("Add row: {a}")),
            (Ok(()), Err(d)) => small(ui, &format!("Delete rows: {d}")),
            (Ok(()), Ok(())) => {}
        }
        if add {
            self.add_row();
        }
        if delete {
            self.ask_delete();
        }
    }

    /// The Add row and Delete rows dialogs, when open.
    pub(super) fn edit_dialogs(&mut self, ctx: &egui::Context, id: &str) {
        if let Some(ask) = &self.delete_ask {
            let mut answer = None;
            let modal = Modal::new(Id::unique(("db-delete", id))).show(ctx, |ui| {
                ui.label(&ask.question);
                small(ui, "Each row is deleted from the copy; nothing is written to the device until you save.");
                ui.horizontal(|ui| {
                    if ui.button("Delete").clicked() {
                        answer = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        answer = Some(false);
                    }
                });
            });
            if answer.is_none() && modal.should_close() {
                answer = Some(false);
            }
            if let Some(a) = answer {
                self.answer_delete(a);
            }
        }
        if let Some(form) = self.add_form.as_mut() {
            let mut answer = None;
            let modal = Modal::new(Id::unique(("db-add", id))).show(ctx, |ui| {
                ui.label(
                    RichText::new(format!("Add a row to {}", shown_name(&form.table))).strong(),
                );
                small(ui, "A blank field takes the column's default.");
                ScrollArea::vertical()
                    .max_height(360.0)
                    .id_salt(("db-add-fields", id))
                    .show(ui, |ui| {
                        egui::Grid::new(("db-add-grid", id))
                            .num_columns(3)
                            .show(ui, |ui| {
                                for (i, f) in form.fields.iter_mut().enumerate() {
                                    ui.add(Label::new(&f.shown).truncate());
                                    egui::ComboBox::from_id_salt(("db-add-kind", id, i))
                                        .selected_text(f.kind.label())
                                        .show_ui(ui, |ui| {
                                            for k in ADD_KINDS {
                                                ui.selectable_value(&mut f.kind, k, k.label());
                                            }
                                        });
                                    if f.kind == InputKind::Null {
                                        small(ui, "Sets NULL.");
                                    } else {
                                        ui.add(
                                            TextEdit::singleline(&mut f.text)
                                                .id(Id::unique(("db-add-text", id, i)))
                                                .char_limit(aemu_core::sqlite::MAX_SQL_LEN)
                                                .hint_text("default"),
                                        );
                                    }
                                    ui.end_row();
                                }
                            });
                    });
                if let Some(e) = &form.error {
                    error_line(ui, e);
                }
                ui.horizontal(|ui| {
                    if ui.button("Add row").clicked() {
                        answer = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        answer = Some(false);
                    }
                });
            });
            if answer.is_none() && modal.should_close() {
                answer = Some(false);
            }
            if let Some(a) = answer {
                self.answer_add(a);
            }
        }
    }
}

/// The selected cell under the grid: what it is, its value, Copy and Save
/// cell to file…, and the editor when it is open on it.
pub(super) fn detail_ui(db: &mut DbPane, ui: &mut Ui, id: &str) {
    let Some(c) = db.cell.as_ref() else {
        return;
    };
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(shown_name(&c.column)).strong());
        if c.ticket.is_some() {
            ui.spinner();
        }
    });
    if let Some(e) = &c.error {
        error_line(ui, e);
        return;
    }
    if db.editor.is_some() {
        editor_ui(db, ui, id);
        return;
    }
    let Some(c) = db.cell.as_mut() else {
        return;
    };
    // Borrowed out and put back below: never cloned per frame.
    let Some(value) = c.value.take() else {
        ui.horizontal(|ui| {
            ui.spinner();
            crate::widgets::muted(ui, READING_WHOLE);
        });
        return;
    };
    let utf8 = c.utf8;
    let mut copy = None;
    let mut save = false;
    let mut set_raw = None;
    ui.horizontal_wrapped(|ui| {
        for form in [CopyAs::Text, CopyAs::Hex, CopyAs::Base64] {
            let ok = copy_allowed(&value, form, utf8).is_ok();
            if ui.add_enabled(ok, Button::new(form.label())).clicked() {
                copy = Some(form);
            }
        }
        save = ui
            .add_enabled(
                !matches!(value, FullValue::Null),
                Button::new("Save cell to file…"),
            )
            .clicked();
        if c.json().is_some() {
            let mut raw = c.raw;
            // Applied once the value is back below: the view is rebuilt
            // from it.
            if ui.checkbox(&mut raw, "Raw").changed() {
                set_raw = Some(raw);
            }
        }
    });
    // Why a Copy is off (the first reason; they say the same per value).
    if let Some(why) = [CopyAs::Text, CopyAs::Hex, CopyAs::Base64]
        .iter()
        .find_map(|f| copy_allowed(&value, *f, utf8).err())
    {
        small(ui, why);
    }
    if matches!(value, FullValue::Null) {
        small(ui, "Save cell to file…: a NULL has nothing to save.");
    }
    if let Some(note) = &c.note {
        small(ui, &sanitize_line(note, false));
    }
    value_ui(c, &value, ui, id);
    // Encoded only now, on the click.
    if let Some(form) = copy
        && let Ok(text) = copy_value(&value, form)
    {
        ui.ctx().copy_text(text);
        c.note = Some(format!(
            "Copied ({}).",
            form.label().trim_start_matches("Copy ")
        ));
    }
    c.value = Some(value);
    if let Some(raw) = set_raw {
        c.set_raw(raw);
    }
    if save {
        db.save_cell_to_file();
    }
}

/// The value itself.
fn value_ui(c: &mut CellDetail, value: &FullValue, ui: &mut Ui, id: &str) {
    match value {
        FullValue::Null => {
            crate::widgets::muted(ui, "NULL");
        }
        FullValue::Int(n) => {
            ui.add(Label::new(RichText::new(n.to_string()).monospace()));
        }
        FullValue::Real(x) => {
            ui.add(Label::new(RichText::new(x.to_string()).monospace()));
        }
        FullValue::TooLarge { len, text } => {
            small(ui, &too_large_text(*len, *text));
        }
        FullValue::Text(_) => {
            if !c.utf8 {
                small(ui, "Not valid UTF-8: shown with replacement characters.");
            }
            if let Some(ValueView::Text(ed)) = c.view.as_mut() {
                let width = ui.available_width();
                ui.allocate_ui(vec2(width, VIEW_HEIGHT), |ui| {
                    ed.show(ui, Id::unique(("db-cell-text", id)), &Highlighter::empty());
                });
            }
        }
        FullValue::Blob(_) => {
            if let Some(ValueView::Hex(h)) = c.view.as_mut() {
                let width = ui.available_width();
                ui.allocate_ui(vec2(width, VIEW_HEIGHT), |ui| {
                    h.show(ui, Id::unique(("db-cell-hex", id)), &mut NoSource);
                });
            }
        }
    }
}

/// The editor: the kinds (an off one with why), the input, Apply and
/// Cancel (Apply off with why).
fn editor_ui(db: &mut DbPane, ui: &mut Ui, id: &str) {
    let ready = db.editor_ready();
    let kinds = db.editor_kinds();
    let too_large = db
        .cell
        .as_ref()
        .and_then(|c| c.value.as_ref())
        .and_then(|v| match v {
            FullValue::TooLarge { len, text } => Some(too_large_text(*len, *text)),
            _ => None,
        });
    if let Some(t) = &too_large {
        small(ui, t);
    }
    let Some(editor) = db.editor.as_mut() else {
        return;
    };
    let mut pick_file = false;
    if !kinds.is_empty() {
        ui.horizontal_wrapped(|ui| {
            for (k, ok) in &kinds {
                let selected = editor.kind == *k;
                let r = ui.add_enabled(ok.is_ok(), Button::selectable(selected, k.label()));
                if r.clicked() {
                    if *k == InputKind::File {
                        pick_file = true;
                    }
                    editor.switch(*k);
                }
            }
        });
        let mut said = Vec::new();
        for (_, ok) in &kinds {
            if let Err(why) = ok
                && !said.contains(why)
            {
                said.push(*why);
                small(ui, why);
            }
        }
    }
    let mut apply = false;
    let mut cancel = false;
    ui.horizontal(|ui| {
        apply = ui
            .add_enabled(ready.is_ok(), Button::new("Apply"))
            .clicked();
        cancel = ui.button("Cancel").clicked();
    });
    if let Err(why) = &ready {
        small(ui, why);
    }
    if let Some(e) = &editor.error {
        error_line(ui, e);
    }
    if editor.started {
        match editor.kind {
            InputKind::Text | InputKind::Hex => {
                let width = ui.available_width();
                ui.allocate_ui(vec2(width, VIEW_HEIGHT), |ui| {
                    editor
                        .body
                        .show(ui, Id::unique(("db-cell-edit", id)), &Highlighter::empty());
                });
            }
            InputKind::Integer | InputKind::Real => {
                ui.add(
                    TextEdit::singleline(&mut editor.line)
                        .id(Id::unique(("db-cell-line", id)))
                        .char_limit(400)
                        .desired_width(240.0),
                );
            }
            InputKind::Null => small(ui, "Apply sets the cell to NULL."),
            InputKind::File => match &editor.file {
                Some(p) => small(
                    ui,
                    &format!(
                        "From {}",
                        sanitize_line(&p.file_name().unwrap_or_default().to_string_lossy(), false)
                    ),
                ),
                None => small(ui, NO_FILE),
            },
        }
    }
    if pick_file {
        db.file_for = Some(FileFor::Editor);
        db.pick = Some(Pick::DbCellOpen);
    }
    if apply {
        db.apply_editor();
    }
    if cancel {
        db.editor = None;
    }
}

#[cfg(test)]
impl DbPane {
    /// The selected cell's answer is held back (a later one is waited for).
    pub fn hold_cell_answer(&mut self) {
        self.settle();
        if let Some(c) = self.cell.as_mut() {
            c.value = None;
            c.view = None;
            c.ticket = Some(u64::MAX);
        }
        if let Some(e) = self.editor.as_mut() {
            e.started = false;
        }
    }

    /// The selected cell's whole value is `value`.
    pub fn fake_cell_value(&mut self, value: FullValue) {
        // A held answer isn't waited for.
        if let Some(c) = self.cell.as_mut().filter(|c| c.ticket == Some(u64::MAX)) {
            c.ticket = None;
        }
        self.settle();
        let ticket = u64::MAX - 1;
        if let Some(c) = self.cell.as_mut() {
            c.ticket = Some(ticket);
        }
        self.apply(aemu_core::sqlite::DbResponse {
            ticket,
            reply: aemu_core::sqlite::DbReply::Cell(Ok(value)),
        });
    }

    pub fn change_count(&self) -> usize {
        self.changes.len()
    }

    /// `n` made-up changes.
    pub fn fill_changes_for_test(&mut self, n: usize) {
        for _ in 0..n {
            self.changes.push(aemu_core::sqlite::Change {
                sql: String::new(),
                params: Vec::new(),
                rows: 1,
                inserted: None,
                fk: false,
                source: aemu_core::sqlite::ChangeSource::Grid,
            });
        }
    }
}
