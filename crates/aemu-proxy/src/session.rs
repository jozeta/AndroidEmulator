//! Traffic session files: recorded flows saved as a zip and loaded back into
//! a read-only store.
//!
//! A session file (`.aemutraffic`) is a zip (deflate) with
//! `manifest.json` (`{"format":"aemu-traffic","version":2,"app":…,
//! "created":…}`), `flows.jsonl` (one [`FlowRecord`] per line, no bodies),
//! `bodies/<flow id>-req` / `bodies/<flow id>-res` (the stored raw bytes)
//! and, for an edited side whose original body was kept,
//! `bodies/<flow id>-req-orig` / `bodies/<flow id>-res-orig` (at most
//! 1 MiB each), and for a WebSocket flow `ws/<flow id>.jsonl` (its kept
//! messages, one JSON object per line: time, direction, kind, close code,
//! full size and the kept bytes in base64; at most 10 000 lines and 16 MiB
//! of message bytes). Version 3 adds [`Attachment`]s: `traces/<name>.json`
//! (details, at most 4 KiB) and `traces/<name>.jsonl` (one line per event,
//! at most 16 MiB, lines at most 64 KiB) for names `[a-z0-9-]{1,64}`, at
//! most 32 of them (and 256 MiB together); this crate keeps their bytes
//! without reading them (the core does). It holds only what the flows and
//! attachments carried: no key, no certificate, no setting. Version 2 added
//! origins, edit marks, originals, rule names, hold outcomes, trailers and
//! WebSocket messages to the records; a version 1 file loads with their
//! defaults, and a version 1 or 2 file's `traces/` entries are not read
//! (counted as left out).
//!
//! A loaded file is hostile input (someone may have sent it). Entries are
//! read only by those exact names, never by a name the file gives, and
//! never extracted to a path; every read is capped with `take(cap + 1)`
//! (the declared sizes can lie): the central directory, the entry count,
//! each entry (an original body at 1 MiB), each JSON line and the total.
//! Original bodies count against the store's metadata budget as they are
//! read; one that doesn't fit is left out and counted. A file over a cap is refused;
//! a line or record that doesn't fit is skipped and counted, and so are a
//! body that the store's budgets can't keep and an entry name that isn't
//! one of ours. The store obeys the live store's budgets.

use std::fmt;
use std::io::{self, BufRead, Read, Seek, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::flow::{
    AppSource, BodyInfo, EditMark, FlowDetail, FlowId, FlowState, Header, HoldOutcome, Origin,
    Original, Protocol, Side, StoreLimits, Transport, path_without_query,
};
use crate::raw::MAX_EDIT_BODY;
use crate::store::FlowStore;
use crate::ws::{MAX_WS_KEPT, MAX_WS_MESSAGE_KEPT, MAX_WS_MESSAGES, WsDir, WsKind, WsMessage};

/// The `format` a session's manifest names.
pub const SESSION_FORMAT: &str = "aemu-traffic";
/// The newest session format this app reads; it writes it only for a
/// session with attachments (one without is written as version 2).
pub const SESSION_VERSION: u32 = 3;
/// The first version with attachments (`traces/`).
const ATTACHMENTS_SINCE: u64 = 3;

/// Most attachments in a session.
pub const MAX_ATTACHMENTS: usize = 32;
/// Largest attachment details entry (`traces/<name>.json`).
pub const MAX_ATTACHMENT_META: usize = 4 * 1024;
/// Largest attachment events entry (`traces/<name>.jsonl`).
pub const MAX_ATTACHMENT_BYTES: usize = 16 << 20;
/// Longest line of an events entry; a longer one is left out on load.
pub const MAX_ATTACHMENT_LINE: usize = 64 * 1024;
/// Most bytes of all attachments together (they are kept in memory).
pub const MAX_ATTACHMENTS_TOTAL: usize = 256 << 20;
/// Longest attachment name.
const ATTACHMENT_NAME_MAX: usize = 64;
const TRACES_DIR: &str = "traces/";

const MANIFEST: &str = "manifest.json";
const FLOWS: &str = "flows.jsonl";

/// One flow in a session file: its row, both header lists and both body
/// facts, and (version 2) its origin, edits, originals' heads, holds and
/// trailers (absent in a version 1 file: the defaults). An original's body
/// is its own entry, not part of the record. Everything in it is untrusted
/// when loaded. `Debug` hides header values, the query, error text and the
/// originals' content.
#[derive(Clone, Serialize, Deserialize)]
pub struct FlowRecord {
    /// The flow's id in the file (bodies are named by it).
    pub id: FlowId,
    pub conn: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub started: OffsetDateTime,
    pub device: String,
    /// An inferred label (see `FlowSummary::package`) unless `app_source`
    /// says a redirect named it; plain text.
    pub package: Option<String>,
    /// How `package` was found (M7; absent, so not written, when inferred:
    /// files stay as 1.4.0 reads and writes them).
    #[serde(default, skip_serializing_if = "AppSource::is_inferred")]
    pub app_source: AppSource,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub req_size: u64,
    pub res_size: u64,
    pub duration_ms: Option<u64>,
    pub state: FlowState,
    pub transport: Transport,
    pub protocol: Option<Protocol>,
    pub req_headers: Vec<Header>,
    pub res_headers: Vec<Header>,
    pub headers_truncated: bool,
    pub req_body: BodyInfo,
    pub res_body: BodyInfo,
    #[serde(default)]
    pub origin: Origin,
    #[serde(default)]
    pub req_edit: EditMark,
    #[serde(default)]
    pub res_edit: EditMark,
    #[serde(default)]
    pub req_original: Option<Original>,
    #[serde(default)]
    pub res_original: Option<Original>,
    #[serde(default)]
    pub rules_applied: Vec<String>,
    #[serde(default)]
    pub req_hold: Option<HoldOutcome>,
    #[serde(default)]
    pub res_hold: Option<HoldOutcome>,
    #[serde(default)]
    pub trailers: Vec<Header>,
    /// WebSocket messages seen on the flow, kept or only counted.
    #[serde(default)]
    pub ws_messages: u64,
    /// The kept WebSocket messages: their own entry, not part of the line.
    #[serde(skip)]
    pub ws: Vec<WsMessage>,
}

impl FlowRecord {
    pub(crate) fn from_detail(d: FlowDetail) -> FlowRecord {
        let s = d.summary;
        FlowRecord {
            id: s.id,
            conn: s.conn,
            started: s.started,
            device: s.device,
            package: s.package,
            app_source: s.app_source,
            method: s.method,
            scheme: s.scheme,
            host: s.host,
            path: s.path,
            status: s.status,
            content_type: s.content_type,
            req_size: s.req_size,
            res_size: s.res_size,
            duration_ms: s.duration_ms,
            state: s.state,
            transport: s.transport,
            protocol: s.protocol,
            req_headers: d.req_headers,
            res_headers: d.res_headers,
            headers_truncated: d.headers_truncated,
            req_body: d.req_body,
            res_body: d.res_body,
            origin: s.origin,
            req_edit: s.req_edit,
            res_edit: s.res_edit,
            req_original: d.req_original,
            res_original: d.res_original,
            rules_applied: d.rules_applied,
            req_hold: d.req_hold,
            res_hold: d.res_hold,
            trailers: d.trailers,
            ws_messages: 0,
            ws: Vec::new(),
        }
    }

    fn original_mut(&mut self, side: Side) -> &mut Option<Original> {
        match side {
            Side::Request => &mut self.req_original,
            Side::Response => &mut self.res_original,
        }
    }
}

impl fmt::Debug for FlowRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowRecord")
            .field("id", &self.id)
            .field("conn", &self.conn)
            .field("started", &self.started)
            .field("device", &self.device)
            .field("package", &self.package)
            .field("app_source", &self.app_source)
            .field("method", &self.method)
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("path", &path_without_query(&self.path))
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("req_size", &self.req_size)
            .field("res_size", &self.res_size)
            .field("duration_ms", &self.duration_ms)
            .field("state", &self.state)
            .field("transport", &self.transport)
            .field("protocol", &self.protocol)
            .field("req_headers", &self.req_headers)
            .field("res_headers", &self.res_headers)
            .field("headers_truncated", &self.headers_truncated)
            .field("req_body", &self.req_body)
            .field("res_body", &self.res_body)
            .field("origin", &self.origin)
            .field("req_edit", &self.req_edit)
            .field("res_edit", &self.res_edit)
            .field("req_original", &self.req_original)
            .field("res_original", &self.res_original)
            .field("rules_applied", &self.rules_applied)
            .field("req_hold", &self.req_hold)
            .field("res_hold", &self.res_hold)
            .field("trailers", &self.trailers)
            .field("ws_messages", &self.ws_messages)
            .field("ws", &format_args!("<{} kept>", self.ws.len()))
            .finish()
    }
}

/// What a load kept: `flows` loaded; `skipped` counts what was left out
/// (a line too long or not a record, a record over a cap or beyond the
/// store's budgets, a body the store couldn't keep, an entry name that
/// isn't one of ours, an attachment's events without its details, and a
/// version 1 or 2 file's `traces/` entries). `attachments` (version 3) in
/// the file's order, each events entry without its blank lines and lines
/// over [`MAX_ATTACHMENT_LINE`]; those long lines are counted in
/// `trace_lines_skipped`. Their content is untrusted and not checked here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadReport {
    pub flows: usize,
    pub skipped: usize,
    pub attachments: Vec<Attachment>,
    pub trace_lines_skipped: usize,
}

/// Extra data saved with the flows (version 3): a Frida trace's details
/// (`meta`, JSON, at most [`MAX_ATTACHMENT_META`]) and events (`jsonl`, one
/// JSON object per line, at most [`MAX_ATTACHMENT_BYTES`]), named
/// `[a-z0-9-]{1,64}` ([`is_attachment_name`]). `Debug` shows the name and
/// the sizes only.
#[derive(Clone, PartialEq, Eq)]
pub struct Attachment {
    pub name: String,
    pub meta: Vec<u8>,
    pub jsonl: Vec<u8>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("name", &self.name)
            .field("meta", &format_args!("<{} bytes>", self.meta.len()))
            .field("jsonl", &format_args!("<{} bytes>", self.jsonl.len()))
            .finish()
    }
}

/// Whether `name` is a valid attachment name: `[a-z0-9-]{1,64}`.
pub fn is_attachment_name(name: &str) -> bool {
    (1..=ATTACHMENT_NAME_MAX).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn attachment_meta_name(name: &str) -> String {
    format!("{TRACES_DIR}{name}.json")
}

fn attachment_events_name(name: &str) -> String {
    format!("{TRACES_DIR}{name}.jsonl")
}

/// The attachment `name` belongs to, and whether it is the events entry:
/// exactly `traces/<name>.json` or `traces/<name>.jsonl` with a valid name.
fn attachment_of(name: &[u8]) -> Option<(&str, bool)> {
    let rest = std::str::from_utf8(name.strip_prefix(TRACES_DIR.as_bytes())?).ok()?;
    let (stem, events) = match rest.strip_suffix(".jsonl") {
        Some(stem) => (stem, true),
        None => (rest.strip_suffix(".json")?, false),
    };
    is_attachment_name(stem).then_some((stem, events))
}

/// Why a session couldn't be saved or loaded. The texts name the file's
/// parts, never its content.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("the file is not a traffic session")]
    NotASession,
    #[error("the session was saved by a newer version of the app (format version {0})")]
    NewerVersion(u32),
    #[error("the session is too large: {0}")]
    TooLarge(&'static str),
    #[error("the session file is damaged: {0}")]
    Corrupt(String),
    #[error("couldn't read or write the file: {0}")]
    Io(String),
    #[error("a trace's name isn't valid or is used twice")]
    BadTraceName,
}

/// The largest session file read (the caps' `file`): a larger one is
/// refused before it is opened as a zip.
pub const MAX_SESSION_FILE: u64 = 4 * 1024 * 1024 * 1024 + 32 * 1024 * 1024 + FILE_SLACK;

/// The caps on a session file. `Default` is the design's values.
#[derive(Debug, Clone)]
pub(crate) struct Caps {
    /// Entries the zip may hold.
    pub entries: usize,
    /// Bytes read while parsing the zip's central directory.
    pub directory: u64,
    pub manifest: u64,
    pub flows: u64,
    /// One JSON line of `flows.jsonl`.
    pub line: usize,
    /// One body entry.
    pub body: u64,
    /// One original body entry.
    pub original: u64,
    /// One flow's WebSocket messages entry.
    pub ws: u64,
    /// Attachments a session may hold.
    pub attachments: usize,
    /// One attachment's details entry.
    pub attachment_meta: u64,
    /// One attachment's events entry.
    pub attachment: u64,
    /// One line of an events entry.
    pub attachment_line: usize,
    /// Every attachment's bytes together (they are kept in memory).
    pub attachments_total: u64,
    /// Uncompressed bytes of all entries together.
    pub total: u64,
    /// The session file itself.
    pub file: u64,
}

/// What a session file may hold beyond its entries' bytes (headers, the
/// central directory, compression overhead).
const FILE_SLACK: u64 = 64 * 1024 * 1024;

impl Default for Caps {
    fn default() -> Self {
        Caps {
            entries: 110_000,
            directory: 32 * 1024 * 1024,
            manifest: 64 * 1024,
            flows: 256 * 1024 * 1024,
            line: 1024 * 1024,
            body: 64 * 1024 * 1024,
            original: MAX_EDIT_BODY as u64,
            // 16 MiB of kept bytes in base64, and 10 000 lines' fields.
            ws: 32 * 1024 * 1024,
            attachments: MAX_ATTACHMENTS,
            attachment_meta: MAX_ATTACHMENT_META as u64,
            attachment: MAX_ATTACHMENT_BYTES as u64,
            attachment_line: MAX_ATTACHMENT_LINE,
            attachments_total: MAX_ATTACHMENTS_TOTAL as u64,
            total: 4 * 1024 * 1024 * 1024,
            // The total, the central directory's budget and some slack.
            file: 4 * 1024 * 1024 * 1024 + 32 * 1024 * 1024 + FILE_SLACK,
        }
    }
}

/// Saves the flows `ids` of `store` (in that order; ids no longer kept are
/// left out) as a session at `dest`, a new owner-only file (`create_new`,
/// 0600: an existing file or a link there is an error, never replaced or
/// followed). A partly written file is removed. Blocking.
pub fn save_session(
    store: &FlowStore,
    ids: &[FlowId],
    dest: &Path,
    app_version: &str,
) -> Result<(), SessionError> {
    save_session_with(store, ids, dest, app_version, &[])
}

/// [`save_session`] with `attachments` (in that order). Refused, before
/// the file is made, when there are more than [`MAX_ATTACHMENTS`], one is
/// over its caps, or a name isn't valid or is used twice.
pub fn save_session_with(
    store: &FlowStore,
    ids: &[FlowId],
    dest: &Path,
    app_version: &str,
    attachments: &[Attachment],
) -> Result<(), SessionError> {
    save_capped(store, ids, dest, app_version, attachments, &Caps::default())
}

pub(crate) fn save_capped(
    store: &FlowStore,
    ids: &[FlowId],
    dest: &Path,
    app_version: &str,
    attachments: &[Attachment],
    caps: &Caps,
) -> Result<(), SessionError> {
    check_attachments(attachments, caps)?;
    // Bytes still queued for the spill writer must be on disk first.
    store.sync();
    let file = aemu_platform::create_private_file(dest).map_err(io_error)?;
    let written = write_session(store, ids, file, app_version, attachments, caps);
    if written.is_err() {
        // The file is ours (`create_new`); a partial session is no use.
        let _ = std::fs::remove_file(dest);
    }
    written
}

/// Whether `attachments` may be saved (see [`save_session_with`]).
fn check_attachments(attachments: &[Attachment], caps: &Caps) -> Result<(), SessionError> {
    if attachments.len() > caps.attachments {
        return Err(SessionError::TooLarge("the number of traces"));
    }
    let mut names = std::collections::HashSet::new();
    let mut total = 0u64;
    for a in attachments {
        if !is_attachment_name(&a.name) || !names.insert(a.name.as_str()) {
            return Err(SessionError::BadTraceName);
        }
        if a.meta.len() as u64 > caps.attachment_meta {
            return Err(SessionError::TooLarge("a trace's details"));
        }
        if a.jsonl.len() as u64 > caps.attachment {
            return Err(SessionError::TooLarge("a trace"));
        }
        total = total.saturating_add((a.meta.len() + a.jsonl.len()) as u64);
    }
    if total > caps.attachments_total {
        return Err(SessionError::TooLarge("the traces"));
    }
    Ok(())
}

/// The largest page read from a stored body while saving.
const SAVE_PAGE: usize = 1024 * 1024;

fn io_error(e: io::Error) -> SessionError {
    SessionError::Io(e.to_string())
}

fn zip_write_error(e: zip::result::ZipError) -> SessionError {
    match e {
        zip::result::ZipError::Io(e) => io_error(e),
        other => SessionError::Io(other.to_string()),
    }
}

fn side_name(side: Side) -> &'static str {
    match side {
        Side::Request => "req",
        Side::Response => "res",
    }
}

fn body_name(file_id: u64, side: Side) -> String {
    format!("bodies/{file_id}-{}", side_name(side))
}

fn original_name(file_id: u64, side: Side) -> String {
    format!("bodies/{file_id}-{}-orig", side_name(side))
}

fn ws_name(file_id: u64) -> String {
    format!("ws/{file_id}.jsonl")
}

/// One line of `ws/<id>.jsonl`.
#[derive(Serialize, Deserialize)]
struct WsLine {
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    dir: WsDir,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<u16>,
    len: u64,
    /// The kept bytes, standard base64.
    data: String,
}

impl WsLine {
    fn of(m: &WsMessage) -> WsLine {
        use base64::Engine as _;
        let code = match m.kind {
            WsKind::Close(code) => code,
            _ => None,
        };
        WsLine {
            at: m.at,
            dir: m.dir,
            kind: m.kind.label().into(),
            code,
            len: m.len,
            data: base64::engine::general_purpose::STANDARD.encode(&m.data),
        }
    }

    /// The message, when the line is within the caps (kept bytes at most
    /// `MAX_WS_MESSAGE_KEPT` and no more than its size) and names a kind.
    fn message(self) -> Option<WsMessage> {
        use base64::Engine as _;
        // Base64 of the largest kept part, so decoding stays bounded.
        if self.data.len() > MAX_WS_MESSAGE_KEPT.div_ceil(3) * 4 {
            return None;
        }
        let data = base64::engine::general_purpose::STANDARD
            .decode(self.data.as_bytes())
            .ok()?;
        if data.len() > MAX_WS_MESSAGE_KEPT || data.len() as u64 > self.len {
            return None;
        }
        Some(WsMessage {
            at: self.at,
            dir: self.dir,
            kind: WsKind::from_label(&self.kind, self.code)?,
            len: self.len,
            data,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: String,
    version: u64,
    #[serde(default)]
    app: String,
    #[serde(default)]
    created: String,
}

/// Counts what goes into the zip against the session caps.
struct Budget {
    left: u64,
}

impl Budget {
    fn spend(&mut self, n: u64, what: &'static str) -> Result<(), SessionError> {
        self.left = self
            .left
            .checked_sub(n)
            .ok_or(SessionError::TooLarge(what))?;
        Ok(())
    }
}

fn write_session(
    store: &FlowStore,
    ids: &[FlowId],
    file: std::fs::File,
    app_version: &str,
    attachments: &[Attachment],
    caps: &Caps,
) -> Result<(), SessionError> {
    let mut total = Budget { left: caps.total };
    let mut zip = zip::ZipWriter::new(io::BufWriter::new(file));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    let created = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let manifest = serde_json::to_vec(&Manifest {
        format: SESSION_FORMAT.into(),
        // The lowest format that holds the content: without attachments,
        // version 2 (which 1.1.0 opens).
        version: if attachments.is_empty() {
            ATTACHMENTS_SINCE - 1
        } else {
            u64::from(SESSION_VERSION)
        },
        app: app_version.into(),
        created,
    })
    .map_err(|e| SessionError::Io(e.to_string()))?;
    total.spend(manifest.len() as u64, "the whole file")?;
    zip.start_file(MANIFEST, options).map_err(zip_write_error)?;
    zip.write_all(&manifest).map_err(io_error)?;

    // The list first (each flow's facts as they are now), then the bodies.
    let mut flows = Budget { left: caps.flows };
    let mut bodies = Vec::new();
    let mut originals = Vec::new();
    let mut sockets = Vec::new();
    zip.start_file(FLOWS, options).map_err(zip_write_error)?;
    for &id in ids {
        let Some(detail) = store.detail(id) else {
            continue;
        };
        for (side, info) in [
            (Side::Request, &detail.req_body),
            (Side::Response, &detail.res_body),
        ] {
            if info.len > 0 {
                bodies.push((id, side, info.len));
            }
        }
        for (side, original) in [
            (Side::Request, &detail.req_original),
            (Side::Response, &detail.res_original),
        ] {
            if original.as_ref().is_some_and(|o| o.body.is_some()) {
                originals.push((id, side));
            }
        }
        let ws = store.ws_page(id, 0, 0);
        if ws.kept > 0 {
            sockets.push(id);
        }
        let mut record = FlowRecord::from_detail(detail);
        record.ws_messages = ws.total;
        let mut line = serde_json::to_vec(&record).map_err(|e| SessionError::Io(e.to_string()))?;
        line.push(b'\n');
        flows.spend(line.len() as u64, "the flow list")?;
        total.spend(line.len() as u64, "the whole file")?;
        zip.write_all(&line).map_err(io_error)?;
    }
    for (id, side, len) in bodies {
        zip.start_file(body_name(id.0, side), options)
            .map_err(zip_write_error)?;
        let mut offset = 0u64;
        while offset < len {
            let want = usize::try_from(len - offset).map_or(SAVE_PAGE, |l| l.min(SAVE_PAGE));
            let page = store
                .body(id, side, crate::flow::BodyForm::Raw, offset, want)
                .filter(|page| !page.is_empty());
            let Some(page) = page else {
                // A flow dropped meanwhile (the live store): what was read
                // stays. Anything else (a spill file that can't be read or
                // is gone, a store shut down) fails the save: the file would
                // be short. The spill writer was synced above, so a body
                // file is never just not written yet.
                if store.detail(id).is_none() {
                    break;
                }
                return Err(SessionError::Io("a stored body couldn't be read".into()));
            };
            total.spend(page.len() as u64, "the whole file")?;
            zip.write_all(&page).map_err(io_error)?;
            offset += page.len() as u64;
        }
    }
    for (id, side) in originals {
        // A flow dropped meanwhile (the live store) has none any more; its
        // record then loads with the head only.
        let Some(body) = store.original_body(id, side) else {
            continue;
        };
        total.spend(body.len() as u64, "the whole file")?;
        zip.start_file(original_name(id.0, side), options)
            .map_err(zip_write_error)?;
        zip.write_all(&body).map_err(io_error)?;
    }
    for id in sockets {
        // A flow dropped meanwhile (the live store) has none any more.
        let page = store.ws_page(id, 0, MAX_WS_MESSAGES);
        if page.messages.is_empty() {
            continue;
        }
        zip.start_file(ws_name(id.0), options)
            .map_err(zip_write_error)?;
        for m in &page.messages {
            let mut line =
                serde_json::to_vec(&WsLine::of(m)).map_err(|e| SessionError::Io(e.to_string()))?;
            line.push(b'\n');
            total.spend(line.len() as u64, "the whole file")?;
            zip.write_all(&line).map_err(io_error)?;
        }
    }
    for a in attachments {
        for (name, bytes) in [
            (attachment_meta_name(&a.name), &a.meta),
            (attachment_events_name(&a.name), &a.jsonl),
        ] {
            total.spend(bytes.len() as u64, "the whole file")?;
            zip.start_file(name, options).map_err(zip_write_error)?;
            zip.write_all(bytes).map_err(io_error)?;
        }
    }
    let out = zip.finish().map_err(zip_write_error)?;
    let file = out.into_inner().map_err(|e| io_error(e.into_error()))?;
    file.sync_all().map_err(io_error)
}

/// Loads the session at `src` into a new read-only store spilling into
/// `spill_dir` (made owner-only; removed with the store). Blocking.
pub fn load_session(
    src: &Path,
    spill_dir: PathBuf,
) -> Result<(FlowStore, LoadReport), SessionError> {
    load_capped(src, spill_dir, &Caps::default(), StoreLimits::default())
}

pub(crate) fn load_capped(
    src: &Path,
    spill_dir: PathBuf,
    caps: &Caps,
    limits: StoreLimits,
) -> Result<(FlowStore, LoadReport), SessionError> {
    // Only a plain file (a FIFO or device could block or never end).
    if !std::fs::metadata(src).map_err(io_error)?.is_file() {
        return Err(SessionError::NotASession);
    }
    let file = std::fs::File::open(src).map_err(io_error)?;
    load_from(file, spill_dir, caps, limits)
}

/// A reader that fails once `left` bytes were read (the zip's central
/// directory is parsed through it; afterwards it is lifted).
struct Metered<R> {
    inner: R,
    left: std::rc::Rc<std::cell::Cell<u64>>,
}

impl<R: Read> Read for Metered<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left.get();
        if left == 0 {
            return Err(io::Error::other("read budget spent"));
        }
        let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
        let n = self.inner.read(&mut buf[..want])?;
        self.left.set(left - n as u64);
        Ok(n)
    }
}

impl<R: Seek> Seek for Metered<R> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Counts what passes through it.
struct Counted<R> {
    inner: R,
    n: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.n += n as u64;
        Ok(n)
    }
}

fn corrupt(e: impl fmt::Display) -> SessionError {
    SessionError::Corrupt(e.to_string())
}

/// What one load may still read, uncompressed, over all entries.
struct Reads {
    left: u64,
}

impl Reads {
    /// The cap for one entry: its own, or what the whole load has left;
    /// with what to call it when it is passed.
    fn cap(&self, own: u64, what: &'static str) -> (u64, &'static str) {
        if self.left < own {
            (self.left, "the whole file")
        } else {
            (own, what)
        }
    }

    fn spend(&mut self, n: u64) {
        self.left = self.left.saturating_sub(n);
    }
}

const EOCD_SIG: [u8; 4] = 0x0605_4b50u32.to_le_bytes();
const LOCATOR_SIG: [u8; 4] = 0x0706_4b50u32.to_le_bytes();
const EOCD64_SIG: [u8; 4] = 0x0606_4b50u32.to_le_bytes();
const EOCD_LEN: usize = 22;
const LOCATOR_LEN: usize = 20;
/// A zip64 end record without extensible data (what the zip crate, and so
/// `save_session`, writes): signature, size field and 44 bytes.
const EOCD64_LEN: u64 = 56;
/// Where the zip crate looks for the end record: the last 22 bytes plus a
/// comment of at most 64 KiB (and its signature).
const EOCD_SEARCH: u64 = EOCD_LEN as u64 + 4 + (1 << 16);

fn le_u16(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 2)
        .map_or(0, |s| u64::from(u16::from_le_bytes([s[0], s[1]])))
}

fn le_u32(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 4).map_or(0, |s| {
        u64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    })
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).map_or(0, |s| {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

/// Reads exactly `len` bytes at `offset` (bounded by the caller).
fn read_at<R: Read + Seek>(r: &mut R, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    r.seek(io::SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// Checks the file size and every end record the zip crate could pick,
/// before it is called: the zip crate reserves memory for the entry count
/// an end record declares (a zip64 one can declare billions) before it
/// reads a single header. Every end-record signature in the crate's search
/// window counts: one declaring more entries than `caps.entries`, or a
/// central directory over `caps.directory`, refuses the file. A zip64
/// locator must point at a plain 56-byte zip64 record right before it (the
/// only kind we write), so the crate has no other one to find. Only
/// bounded reads: the last 64 KiB and 76 bytes per locator.
fn check_end_records<R: Read + Seek>(r: &mut R, caps: &Caps) -> Result<(), SessionError> {
    let len = r.seek(io::SeekFrom::End(0)).map_err(io_error)?;
    if len > caps.file {
        return Err(SessionError::TooLarge("the file"));
    }
    let start = len.saturating_sub(EOCD_SEARCH);
    // At most `EOCD_SEARCH` bytes.
    let tail = read_at(r, start, usize::try_from(len - start).unwrap_or(0)).map_err(io_error)?;
    let over = |entries: u64, directory: u64| -> Result<(), SessionError> {
        if entries > caps.entries as u64 {
            return Err(SessionError::TooLarge("the number of entries"));
        }
        if directory > caps.directory {
            return Err(SessionError::TooLarge("the list of entries"));
        }
        Ok(())
    };
    for at in (0..tail.len().saturating_sub(3)).filter(|&i| tail[i..i + 4] == EOCD_SIG) {
        let eocd = &tail[at..];
        // Total entries and the directory's size (absent bytes read as 0,
        // which the zip crate refuses; all ones means "see the zip64
        // record", checked below).
        let directory = le_u32(eocd, 12);
        over(
            le_u16(eocd, 10),
            if directory == u64::from(u32::MAX) {
                0
            } else {
                directory
            },
        )?;
        let eocd_offset = start + at as u64;
        let Some(locator_offset) = eocd_offset.checked_sub(LOCATOR_LEN as u64) else {
            continue;
        };
        let locator = read_at(r, locator_offset, LOCATOR_LEN).map_err(io_error)?;
        if locator[..4] != LOCATOR_SIG {
            continue;
        }
        let record_offset = le_u64(&locator, 8);
        if locator_offset.checked_sub(record_offset) != Some(EOCD64_LEN) {
            return Err(SessionError::NotASession);
        }
        // The crate takes any zip64 record ending at the locator from that
        // offset on: with a 56-byte window, these are all of them. Its
        // fields are read on into the locator and end record, as the
        // crate would.
        let to_end = (EOCD64_LEN as usize + LOCATOR_LEN + EOCD_LEN)
            .min(usize::try_from(len - record_offset).unwrap_or(0));
        let window = read_at(r, record_offset, to_end).map_err(io_error)?;
        let starts = (EOCD64_LEN as usize).min(window.len().saturating_sub(3));
        for i in (0..starts).filter(|&i| window[i..i + 4] == EOCD64_SIG) {
            let record = &window[i..];
            over(
                le_u64(record, 32).max(le_u64(record, 24)),
                le_u64(record, 40),
            )?;
        }
    }
    r.seek(io::SeekFrom::Start(0)).map_err(io_error)?;
    Ok(())
}

/// The end-record check `load_session` runs before the zip crate sees a
/// file, for other readers of hostile zips: refuses (`TooLarge`) a file
/// over `file` bytes, an end record declaring more than `entries` entries
/// or a central directory over `directory` bytes, and (`NotASession`) a
/// zip64 locator that does not point at a plain zip64 record right before
/// it. Bounded reads only; leaves `r` at the start.
pub fn check_zip_end_records<R: Read + Seek>(
    r: &mut R,
    file: u64,
    entries: usize,
    directory: u64,
) -> Result<(), SessionError> {
    let caps = Caps {
        entries,
        directory,
        file,
        ..Caps::default()
    };
    check_end_records(r, &caps)
}

fn load_from<R: Read + Seek>(
    reader: R,
    spill_dir: PathBuf,
    caps: &Caps,
    limits: StoreLimits,
) -> Result<(FlowStore, LoadReport), SessionError> {
    let mut reader = reader;
    check_end_records(&mut reader, caps)?;
    let budget = std::rc::Rc::new(std::cell::Cell::new(caps.directory));
    let metered = Metered {
        inner: reader,
        left: std::rc::Rc::clone(&budget),
    };
    let mut archive = match zip::ZipArchive::new(io::BufReader::new(metered)) {
        Ok(archive) => archive,
        Err(_) if budget.get() == 0 => return Err(SessionError::TooLarge("the list of entries")),
        Err(_) => return Err(SessionError::NotASession),
    };
    budget.set(u64::MAX);
    if archive.len() > caps.entries {
        return Err(SessionError::TooLarge("the number of entries"));
    }
    // Two entries of one name: zip tools could disagree on which is meant.
    if archive.has_duplicate_names() {
        return Err(corrupt("an entry name is used twice"));
    }
    let mut reads = Reads { left: caps.total };

    // The manifest says whether this is a session we can read.
    let manifest = {
        let (cap, what) = reads.cap(caps.manifest, MANIFEST);
        let mut entry = match archive.by_name(MANIFEST) {
            Ok(entry) => entry,
            Err(zip::result::ZipError::FileNotFound) => return Err(SessionError::NotASession),
            Err(e) => return Err(corrupt(e)),
        };
        if entry.size() > cap {
            return Err(SessionError::TooLarge(what));
        }
        let mut bytes = Vec::new();
        (&mut entry)
            .take(cap + 1)
            .read_to_end(&mut bytes)
            .map_err(corrupt)?;
        if bytes.len() as u64 > cap {
            return Err(SessionError::TooLarge(what));
        }
        reads.spend(bytes.len() as u64);
        serde_json::from_slice::<Manifest>(&bytes).map_err(|_| SessionError::NotASession)?
    };
    if manifest.format != SESSION_FORMAT {
        return Err(SessionError::NotASession);
    }
    if manifest.version > u64::from(SESSION_VERSION) {
        return Err(SessionError::NewerVersion(
            u32::try_from(manifest.version).unwrap_or(u32::MAX),
        ));
    }
    if manifest.version == 0 {
        return Err(corrupt("the manifest names no format version"));
    }

    let with_attachments = manifest.version >= ATTACHMENTS_SINCE;
    let mut skipped = foreign_entries(&archive, with_attachments);
    // Attachments before the store is made: a file over their caps is
    // refused without one.
    let (attachments, lonely, trace_lines_skipped) = if with_attachments {
        read_attachments(&mut archive, caps, &mut reads)?
    } else {
        (Vec::new(), 0, 0)
    };
    skipped += lonely;
    let records = {
        let (cap, what) = reads.cap(caps.flows, FLOWS);
        let entry = match archive.by_name(FLOWS) {
            Ok(entry) => entry,
            Err(zip::result::ZipError::FileNotFound) => {
                return Err(corrupt("the flow list is missing"));
            }
            Err(e) => return Err(corrupt(e)),
        };
        if entry.size() > cap {
            return Err(SessionError::TooLarge(what));
        }
        let mut counted = Counted {
            inner: entry.take(cap + 1),
            n: 0,
        };
        let (records, bad, meta) =
            read_records(&mut io::BufReader::new(&mut counted), caps.line, &limits)
                .map_err(corrupt)?;
        if counted.n > cap {
            return Err(SessionError::TooLarge(what));
        }
        reads.spend(counted.n);
        skipped += bad;
        (records, meta)
    };
    let (mut records, mut meta) = records;

    // Original bodies, for records that name an original, within the
    // metadata budget the records started. Not for a record the import
    // will leave out (a repeated id, or over a cap): its body would only
    // use up the budget.
    let mut seen = std::collections::HashSet::new();
    for record in &mut records {
        let file_id = record.id.0;
        if !seen.insert(file_id) || !crate::store::record_fits(record, &limits) {
            continue;
        }
        for side in [Side::Request, Side::Response] {
            let Some(original) = record.original_mut(side).as_mut() else {
                continue;
            };
            let Some(index) = archive.index_for_name(&original_name(file_id, side)) else {
                continue;
            };
            let (cap, what) = reads.cap(caps.original, "an original body");
            let entry = archive.by_index(index).map_err(corrupt)?;
            if entry.size() > cap {
                return Err(SessionError::TooLarge(what));
            }
            let mut bytes = Vec::new();
            entry
                .take(cap + 1)
                .read_to_end(&mut bytes)
                .map_err(corrupt)?;
            if bytes.len() as u64 > cap {
                return Err(SessionError::TooLarge(what));
            }
            reads.spend(bytes.len() as u64);
            if meta.saturating_add(bytes.len()) > limits.max_meta {
                skipped += 1;
                continue;
            }
            meta += bytes.len();
            bytes.shrink_to_fit();
            original.body = Some(bytes);
        }
        // The flow's WebSocket messages, within the same budget.
        let Some(index) = archive.index_for_name(&ws_name(file_id)) else {
            continue;
        };
        let (cap, what) = reads.cap(caps.ws, "a WebSocket message list");
        let entry = archive.by_index(index).map_err(corrupt)?;
        if entry.size() > cap {
            return Err(SessionError::TooLarge(what));
        }
        let mut counted = Counted {
            inner: entry.take(cap + 1),
            n: 0,
        };
        let (messages, bad, used) = read_ws_lines(
            &mut io::BufReader::new(&mut counted),
            caps.line,
            limits.max_meta.saturating_sub(meta),
        )
        .map_err(corrupt)?;
        if counted.n > cap {
            return Err(SessionError::TooLarge(what));
        }
        reads.spend(counted.n);
        skipped += bad;
        meta += used;
        record.ws = messages;
    }

    let body_cap = caps.body;
    let mut bodies =
        |file_id: u64, side: Side, out: &mut dyn Write| -> Result<bool, SessionError> {
            let Some(index) = archive.index_for_name(&body_name(file_id, side)) else {
                return Ok(false);
            };
            let (cap, what) = reads.cap(body_cap, "a body");
            let entry = archive.by_index(index).map_err(corrupt)?;
            if entry.size() > cap {
                return Err(SessionError::TooLarge(what));
            }
            let mut counted = Counted {
                inner: entry.take(cap + 1),
                n: 0,
            };
            io::copy(&mut counted, out).map_err(corrupt)?;
            if counted.n > cap {
                return Err(SessionError::TooLarge(what));
            }
            reads.spend(counted.n);
            Ok(true)
        };
    let (store, cut) = FlowStore::import_read_only(records, &mut bodies, spill_dir, limits)?;
    let flows = store.ids().len();
    Ok((
        store,
        LoadReport {
            flows,
            skipped: skipped + cut,
            attachments,
            trace_lines_skipped,
        },
    ))
}

/// The messages of one `ws/<id>.jsonl`, how many lines were left out (too
/// long, not a message, over a cap, or beyond `room` bytes of memory) and
/// the memory the kept ones take. At most `MAX_WS_MESSAGES` messages and
/// `MAX_WS_KEPT` bytes are kept; blank lines are passed over.
fn read_ws_lines(
    reader: &mut impl BufRead,
    max_line: usize,
    room: usize,
) -> io::Result<(Vec<WsMessage>, usize, usize)> {
    let mut messages: Vec<WsMessage> = Vec::new();
    let mut skipped = 0;
    let mut kept_bytes = 0usize;
    let mut used = 0usize;
    let mut buf = Vec::new();
    while let Some(too_long) = read_line_capped(reader, &mut buf, max_line)? {
        if too_long {
            skipped += 1;
            continue;
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Some(m) = serde_json::from_slice::<WsLine>(&buf)
            .ok()
            .and_then(WsLine::message)
        else {
            skipped += 1;
            continue;
        };
        let cost = std::mem::size_of::<WsMessage>() + m.data.len();
        if messages.len() >= MAX_WS_MESSAGES
            || kept_bytes + m.data.len() > MAX_WS_KEPT
            || used + cost > room
        {
            skipped += 1;
            continue;
        }
        kept_bytes += m.data.len();
        used += cost;
        messages.push(m);
    }
    messages.shrink_to_fit();
    Ok((messages, skipped, used))
}

/// Entries whose names are none of ours (never opened; counted); an
/// attachment's entry counts too in a file of a version without them.
fn foreign_entries<R: Read + Seek>(archive: &zip::ZipArchive<R>, with_attachments: bool) -> usize {
    archive
        .file_names_raw()
        .filter(|name| !is_our_name(name) || (!with_attachments && attachment_of(name).is_some()))
        .count()
}

/// The attachments of a version 3 file, in the order of their details
/// entries; how many events entries had no details (left out, counted);
/// how many lines were too long. Refused when the file names more than
/// `caps.attachments` (details or events, by name) or an entry is over its
/// cap. Only entries named exactly as we write them are opened.
fn read_attachments<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    caps: &Caps,
    reads: &mut Reads,
) -> Result<(Vec<Attachment>, usize, usize), SessionError> {
    // Names in the file's order; whether each has its details entry.
    let mut names: Vec<(String, bool)> = Vec::new();
    for raw in archive.file_names_raw() {
        let Some((name, events)) = attachment_of(raw) else {
            continue;
        };
        if let Some(seen) = names.iter_mut().find(|(n, _)| n == name) {
            seen.1 |= !events;
            continue;
        }
        if names.len() >= caps.attachments {
            return Err(SessionError::TooLarge("the number of traces"));
        }
        names.push((name.to_owned(), !events));
    }
    let lonely = names.iter().filter(|(_, meta)| !meta).count();
    let mut total = 0u64;
    let mut lines_skipped = 0;
    let mut out = Vec::new();
    for (name, _) in names.into_iter().filter(|(_, meta)| *meta) {
        let meta = {
            let index = archive
                .index_for_name(&attachment_meta_name(&name))
                .ok_or_else(|| corrupt("a trace's details are missing"))?;
            let (cap, what) = reads.cap(caps.attachment_meta, "a trace's details");
            let entry = archive.by_index(index).map_err(corrupt)?;
            if entry.size() > cap {
                return Err(SessionError::TooLarge(what));
            }
            let mut bytes = Vec::new();
            entry
                .take(cap + 1)
                .read_to_end(&mut bytes)
                .map_err(corrupt)?;
            if bytes.len() as u64 > cap {
                return Err(SessionError::TooLarge(what));
            }
            reads.spend(bytes.len() as u64);
            bytes
        };
        let mut jsonl = Vec::new();
        if let Some(index) = archive.index_for_name(&attachment_events_name(&name)) {
            let (cap, what) = reads.cap(caps.attachment, "a trace");
            let entry = archive.by_index(index).map_err(corrupt)?;
            if entry.size() > cap {
                return Err(SessionError::TooLarge(what));
            }
            let mut counted = Counted {
                inner: entry.take(cap + 1),
                n: 0,
            };
            let mut reader = io::BufReader::new(&mut counted);
            let mut buf = Vec::new();
            while let Some(too_long) =
                read_line_capped(&mut reader, &mut buf, caps.attachment_line).map_err(corrupt)?
            {
                if too_long {
                    lines_skipped += 1;
                    continue;
                }
                if buf.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                // What is kept never passes the entry's cap.
                if (jsonl.len() + buf.len() + 1) as u64 > cap {
                    return Err(SessionError::TooLarge(what));
                }
                jsonl.extend_from_slice(&buf);
                jsonl.push(b'\n');
            }
            drop(reader);
            if counted.n > cap {
                return Err(SessionError::TooLarge(what));
            }
            reads.spend(counted.n);
        }
        total = total.saturating_add((meta.len() + jsonl.len()) as u64);
        if total > caps.attachments_total {
            return Err(SessionError::TooLarge("the traces"));
        }
        jsonl.shrink_to_fit();
        out.push(Attachment { name, meta, jsonl });
    }
    Ok((out, lonely, lines_skipped))
}

/// `manifest.json`, `flows.jsonl`, `bodies/<id>-req|res`,
/// `bodies/<id>-req|res-orig`, `ws/<id>.jsonl` or
/// `traces/<name>.json|jsonl`, exactly as we write them (an id without
/// leading zeros, a name in `[a-z0-9-]{1,64}`).
fn is_our_name(name: &[u8]) -> bool {
    if name == MANIFEST.as_bytes() || name == FLOWS.as_bytes() || attachment_of(name).is_some() {
        return true;
    }
    if let Some(id) = name
        .strip_prefix(b"ws/")
        .and_then(|rest| rest.strip_suffix(b".jsonl"))
    {
        return std::str::from_utf8(id)
            .ok()
            .and_then(|id| id.parse::<u64>().ok())
            .is_some_and(|id| ws_name(id).as_bytes() == name);
    }
    let Some(rest) = name.strip_prefix(b"bodies/") else {
        return false;
    };
    let Ok(rest) = std::str::from_utf8(rest) else {
        return false;
    };
    let Some((id, side)) = rest.split_once('-') else {
        return false;
    };
    let (side, original) = match side {
        "req" => (Side::Request, false),
        "res" => (Side::Response, false),
        "req-orig" => (Side::Request, true),
        "res-orig" => (Side::Response, true),
        _ => return false,
    };
    id.parse::<u64>().is_ok_and(|id| {
        let ours = if original {
            original_name(id, side)
        } else {
            body_name(id, side)
        };
        ours.as_bytes() == name
    })
}

/// The records of `flows.jsonl`, how many lines were left out (too long,
/// not a record, or beyond what the store can hold: `max_flows`, and about
/// `max_meta` of memory, so a hostile list can't fill memory before the
/// store's own checks) and the memory the records take. Blank lines are
/// passed over. A record's originals come without bodies (those are
/// entries of their own).
fn read_records(
    reader: &mut impl BufRead,
    max_line: usize,
    limits: &StoreLimits,
) -> io::Result<(Vec<FlowRecord>, usize, usize)> {
    let mut records = Vec::new();
    let mut skipped = 0;
    let mut meta = 0usize;
    let mut buf = Vec::new();
    while let Some(too_long) = read_line_capped(reader, &mut buf, max_line)? {
        if too_long {
            skipped += 1;
            continue;
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(record) = serde_json::from_slice::<FlowRecord>(&buf) else {
            skipped += 1;
            continue;
        };
        let size = crate::store::record_meta(&record);
        if records.len() >= limits.max_flows.max(1) || meta.saturating_add(size) > limits.max_meta {
            skipped += 1;
            continue;
        }
        meta += size;
        records.push(record);
    }
    Ok((records, skipped, meta))
}

/// Reads one line (without its `\n`) into `buf`, keeping at most `max`
/// bytes: `Some(true)` when it was longer (the rest is passed over),
/// `None` at the end.
fn read_line_capped(
    reader: &mut impl BufRead,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<Option<bool>> {
    buf.clear();
    let mut too_long = false;
    let mut any = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(avail) => avail,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Ok(any.then_some(too_long));
        }
        any = true;
        let newline = avail.iter().position(|&b| b == b'\n');
        let chunk = &avail[..newline.unwrap_or(avail.len())];
        if !too_long {
            if buf.len() + chunk.len() > max {
                too_long = true;
                buf.clear();
                buf.shrink_to(max);
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let used = newline.map_or(avail.len(), |at| at + 1);
        reader.consume(used);
        if newline.is_some() {
            return Ok(Some(too_long));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{BodyForm, EditMark, HoldOutcome, NewFlow, Origin, Original};
    use crate::raw::{
        MAX_EDIT_BODY, RequestHead, ResponseHead, render_request_head, render_response_head,
    };
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(5);

    fn new_flow(method: &str, path: &str) -> NewFlow {
        NewFlow {
            started: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
            device: "Pixel_Research".into(),
            conn: 7,
            method: method.into(),
            scheme: "https".into(),
            host: "api.example.com".into(),
            path: path.into(),
            protocol: Some(Protocol::Http2),
            transport: Transport::Tcp,
            origin: Origin::Device,
        }
    }

    fn header(name: &str, value: &[u8]) -> Header {
        Header {
            name: name.into(),
            value: value.to_vec(),
        }
    }

    /// 300 KiB: larger than the in-memory body limit, so it spills.
    fn big_body() -> Vec<u8> {
        (0..300 * 1024u32).map(|i| (i % 251) as u8).collect()
    }

    /// Three flows: a GET with a binary header value and a small response,
    /// a POST with a spilled request body, and a failed one.
    fn sample_store(dir: &Path) -> (FlowStore, Vec<FlowId>) {
        let store = FlowStore::new(dir.join("live"), StoreLimits::default());
        let a = store.begin(
            new_flow("GET", "/v1/items?page=2"),
            vec![
                header("accept", b"*/*"),
                header("x-bin", &[0xff, 0x00, 0x80]),
            ],
        );
        store.set_package_for_conn("Pixel_Research", 7, "com.example.app".into());
        store.respond(a, 200, vec![header("content-type", b"application/json")]);
        let mut sink = store.body_sink(a, Side::Response);
        sink.write(b"{\"items\":[1,2,3]}");
        sink.close();
        store.finish(a, FlowState::Complete);

        let b = store.begin(new_flow("POST", "/upload"), vec![]);
        let mut sink = store.body_sink(b, Side::Request);
        for part in big_body().chunks(16 * 1024) {
            sink.write(part);
        }
        sink.close();
        store.respond(b, 201, vec![]);
        store.finish(b, FlowState::Complete);

        let c = store.begin(new_flow("GET", "/fails"), vec![]);
        store.finish(c, FlowState::Error("connection reset".into()));
        store.sync();
        (store, vec![a, b, c])
    }

    /// The sample flows plus an edited, held Repeater flow with trailers.
    fn sample_store_v2(dir: &Path) -> (FlowStore, Vec<FlowId>) {
        let (store, mut ids) = sample_store(dir);
        let sent = vec![header("authorization", b"Bearer device")]; // secret-scan:allow
        let mut new = new_flow("POST", "/grpc.Service/Call");
        new.origin = Origin::Repeater;
        let d = store.begin(new, sent.clone());
        store.edit_request(
            d,
            &RequestHead {
                method: "POST".into(),
                target: "/grpc.Service/Edited".into(),
                headers: vec![header("content-type", b"application/grpc")],
            },
            EditMark {
                rules: true,
                hand: true,
            },
            Some(Original {
                body_changed: false,
                head: render_request_head(&RequestHead {
                    method: "POST".into(),
                    target: "/grpc.Service/Call".into(),
                    headers: sent,
                }),
                body: Some(vec![0, 1, 2, 0xff]),
            }),
            &["strip-auth".into(), "rename".into()],
        );
        store.set_hold(d, Side::Request, HoldOutcome::Edited);
        let mut sink = store.body_sink(d, Side::Request);
        sink.write(b"edited body");
        sink.close();
        let got = vec![header("content-type", b"application/grpc")];
        store.respond(d, 200, got.clone());
        store.edit_response(
            d,
            &ResponseHead {
                status: 500,
                reason: "Boom".into(),
                headers: got.clone(),
            },
            EditMark {
                rules: false,
                hand: true,
            },
            Some(Original {
                body_changed: false,
                head: render_response_head(&ResponseHead {
                    status: 200,
                    reason: "OK".into(),
                    headers: got,
                }),
                body: None,
            }),
            &[],
        );
        store.set_hold(d, Side::Response, HoldOutcome::AutoForwarded);
        store.set_trailers(d, vec![header("grpc-status", b"0")]);
        store.finish(d, FlowState::Complete);
        store.sync();
        ids.push(d);
        (store, ids)
    }

    fn saved(dir: &Path) -> (PathBuf, FlowStore, Vec<FlowId>) {
        let (store, ids) = sample_store_v2(dir);
        let dest = dir.join("one.aemutraffic");
        save_session(&store, &ids, &dest, "0.3.0").unwrap();
        (dest, store, ids)
    }

    fn body_of(store: &FlowStore, id: FlowId, side: Side) -> Vec<u8> {
        store.body(id, side, BodyForm::Raw, 0, 1 << 26).unwrap()
    }

    fn rows(store: &FlowStore) -> Vec<crate::flow::FlowSummary> {
        store.summaries_since(0, 2000).rows
    }

    fn record(id: u64) -> FlowRecord {
        FlowRecord {
            id: FlowId(id),
            conn: 1,
            started: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
            device: "Phone".into(),
            package: Some("com.example".into()),
            app_source: AppSource::Inferred,
            method: "GET".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            path: format!("/{id}"),
            status: Some(200),
            content_type: None,
            req_size: 0,
            res_size: 5,
            duration_ms: Some(3),
            state: FlowState::Complete,
            transport: Transport::Tcp,
            protocol: Some(Protocol::Http1),
            req_headers: vec![],
            res_headers: vec![],
            headers_truncated: false,
            req_body: BodyInfo::default(),
            res_body: BodyInfo {
                len: 5,
                ..BodyInfo::default()
            },
            origin: Origin::Device,
            req_edit: EditMark::default(),
            res_edit: EditMark::default(),
            req_original: None,
            res_original: None,
            rules_applied: vec![],
            req_hold: None,
            res_hold: None,
            trailers: vec![],
            ws_messages: 0,
            ws: vec![],
        }
    }

    fn line(r: &FlowRecord) -> String {
        serde_json::to_string(r).unwrap()
    }

    fn manifest(version: u32) -> String {
        format!(
            "{{\"format\":\"{SESSION_FORMAT}\",\"version\":{version},\"app\":\"0.3.0\",\"created\":\"2026-12-16T00:00:00Z\"}}"
        )
    }

    /// One entry of a hand-built zip: stored (no compression), with an
    /// optional declared (uncompressed) size that may lie.
    struct Entry<'a> {
        name: &'a str,
        data: &'a [u8],
        declared: Option<u64>,
    }

    fn e<'a>(name: &'a str, data: &'a [u8]) -> Entry<'a> {
        Entry {
            name,
            data,
            declared: None,
        }
    }

    /// A zip written by hand, so names and sizes can be anything (zip64
    /// extra fields when a declared size passes 4 GiB).
    fn raw_zip(entries: &[Entry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for en in entries {
            let mut crc = flate2::Crc::new();
            crc.update(en.data);
            let crc = crc.sum();
            let csize = en.data.len() as u64;
            let usize_ = en.declared.unwrap_or(csize);
            let zip64 = usize_ > u32::MAX as u64;
            let (c32, u32_) = if zip64 {
                (u32::MAX, u32::MAX)
            } else {
                (csize as u32, usize_ as u32)
            };
            let mut extra = Vec::new();
            if zip64 {
                extra.extend_from_slice(&1u16.to_le_bytes());
                extra.extend_from_slice(&16u16.to_le_bytes());
                extra.extend_from_slice(&usize_.to_le_bytes());
                extra.extend_from_slice(&csize.to_le_bytes());
            }
            let offset = out.len() as u32;
            let version: u16 = if zip64 { 45 } else { 20 };
            // Local header.
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&version.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0x21u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&c32.to_le_bytes());
            out.extend_from_slice(&u32_.to_le_bytes());
            out.extend_from_slice(&(en.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            out.extend_from_slice(en.name.as_bytes());
            out.extend_from_slice(&extra);
            out.extend_from_slice(en.data);
            // Central directory header.
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&version.to_le_bytes());
            central.extend_from_slice(&version.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0x21u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&c32.to_le_bytes());
            central.extend_from_slice(&u32_.to_le_bytes());
            central.extend_from_slice(&(en.name.len() as u16).to_le_bytes());
            central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk
            central.extend_from_slice(&0u16.to_le_bytes()); // internal
            central.extend_from_slice(&0u32.to_le_bytes()); // external
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(en.name.as_bytes());
            central.extend_from_slice(&extra);
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn load(path: &Path, dir: &Path) -> Result<(FlowStore, LoadReport), SessionError> {
        load_session(path, dir.join("spill"))
    }

    /// Every file and folder below `dir` (relative paths).
    fn tree(dir: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let p = entry.unwrap().path();
                out.push(p.strip_prefix(dir).unwrap().display().to_string());
                if std::fs::symlink_metadata(&p).unwrap().is_dir() {
                    stack.push(p);
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn save_then_load_roundtrips_flows_and_bodies() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, live, ids) = saved(tmp.path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // `create_new`: an existing file is never replaced.
        let before = std::fs::read(&dest).unwrap();
        assert!(matches!(
            save_session(&live, &ids, &dest, "0.3.0"),
            Err(SessionError::Io(_))
        ));
        assert_eq!(std::fs::read(&dest).unwrap(), before);

        let (loaded, report) = load(&dest, tmp.path()).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 4,
                skipped: 0,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        assert!(loaded.read_only());
        assert_ne!(loaded.version().0, live.version().0, "a new epoch");
        let (old, new) = (rows(&live), rows(&loaded));
        assert_eq!(new.len(), 4);
        for (o, n) in old.iter().zip(&new) {
            assert_eq!(o.started, n.started);
            assert_eq!(o.device, n.device);
            assert_eq!(o.package, n.package);
            assert_eq!(o.method, n.method);
            assert_eq!(o.url(), n.url());
            assert_eq!(o.status, n.status);
            assert_eq!(o.content_type, n.content_type);
            assert_eq!((o.req_size, o.res_size), (n.req_size, n.res_size));
            assert_eq!(o.duration_ms, n.duration_ms);
            assert_eq!(o.state, n.state);
            assert_eq!(o.protocol, n.protocol);
            let (od, nd) = (live.detail(o.id).unwrap(), loaded.detail(n.id).unwrap());
            assert_eq!(od.req_headers, nd.req_headers);
            assert_eq!(od.res_headers, nd.res_headers);
            assert_eq!(od.req_body, nd.req_body);
            assert_eq!(od.res_body, nd.res_body);
            for side in [Side::Request, Side::Response] {
                assert_eq!(body_of(&live, o.id, side), body_of(&loaded, n.id, side));
            }
        }
        assert_eq!(new[0].package.as_deref(), Some("com.example.app"));
        assert_eq!(body_of(&loaded, new[1].id, Side::Request), big_body());
        // The spilled body is in the loaded store's own folder.
        assert!(tmp.path().join("spill").read_dir().unwrap().count() >= 1);
        assert!(loaded.shutdown(WAIT));
        assert!(!tmp.path().join("spill").exists());
    }

    #[test]
    fn save_failure_removes_the_partial_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, ids) = sample_store(tmp.path());
        let dest = tmp.path().join("big.aemutraffic");
        let caps = Caps {
            total: 64 * 1024,
            ..Caps::default()
        };
        assert!(matches!(
            save_capped(&store, &ids, &dest, "0.3.0", &[], &caps),
            Err(SessionError::TooLarge(_))
        ));
        assert!(!dest.exists());
        // A link at the destination is an error, never followed.
        #[cfg(unix)]
        {
            let target = tmp.path().join("precious.txt");
            std::fs::write(&target, "keep me").unwrap();
            let link = tmp.path().join("link.aemutraffic");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(save_session(&store, &ids, &link, "0.3.0").is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me");
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
    }

    #[test]
    fn newer_version_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let flows = line(&record(1));
        let m = "{\"format\":\"aemu-traffic\",\"version\":99}";
        let zip = raw_zip(&[e(MANIFEST, m.as_bytes()), e(FLOWS, flows.as_bytes())]);
        let path = write_file(tmp.path(), "v99.aemutraffic", &zip);
        let err = load(&path, tmp.path()).unwrap_err();
        assert!(matches!(err, SessionError::NewerVersion(99)));
        assert!(err.to_string().contains("99"), "{err}");
        // Another format is not a session.
        let m = "{\"format\":\"something-else\",\"version\":1}";
        let zip = raw_zip(&[e(MANIFEST, m.as_bytes()), e(FLOWS, flows.as_bytes())]);
        let path = write_file(tmp.path(), "other.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::NotASession)
        ));
        assert!(!tmp.path().join("spill").exists(), "no store was made");
    }

    #[test]
    fn foreign_entry_names_are_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let m = manifest(1);
        let flows = line(&record(1));
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/1-res", b"hello"),
            e("../evil", b"EVIL"),
            e("/abs", b"ABS"),
            e("bodies/../../x", b"X"),
            e("bodies/01-res", b"leading zero"),
        ]);
        let path = write_file(tmp.path(), "names.aemutraffic", &zip);
        let (store, report) = load_session(&path, work.join("spill")).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 1,
                skipped: 4,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        let row = &rows(&store)[0];
        assert_eq!(body_of(&store, row.id, Side::Response), b"hello");
        // Nothing was written anywhere but the spill folder.
        assert_eq!(tree(&work), ["spill"]);
        assert_eq!(tree(&work.join("spill")), Vec::<String>::new());
        assert!(!tmp.path().join("evil").exists());
        assert!(!tmp.path().join("x").exists());
        assert!(!Path::new("/abs").exists());
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn oversize_entry_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(1);
        let flows = line(&record(1));
        let ten_gib = 10 * 1024 * 1024 * 1024;
        // A flow list that declares 10 GiB.
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            Entry {
                name: FLOWS,
                data: flows.as_bytes(),
                declared: Some(ten_gib),
            },
        ]);
        let path = write_file(tmp.path(), "a.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::TooLarge(_))
        ));
        // A body that declares 10 GiB.
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            Entry {
                name: "bodies/1-res",
                data: b"hello",
                declared: Some(ten_gib),
            },
        ]);
        let path = write_file(tmp.path(), "b.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::TooLarge(_))
        ));
        // Honest sizes over the caps.
        let caps = Caps {
            flows: 64,
            ..Caps::default()
        };
        let long = format!("{flows}\n{flows}\n");
        let zip = raw_zip(&[e(MANIFEST, m.as_bytes()), e(FLOWS, long.as_bytes())]);
        let path = write_file(tmp.path(), "c.aemutraffic", &zip);
        assert!(matches!(
            load_capped(&path, tmp.path().join("s1"), &caps, StoreLimits::default()),
            Err(SessionError::TooLarge(_))
        ));
        // The stream holds more than declared: reading stops at the cap.
        let caps = Caps {
            body: 1024,
            ..Caps::default()
        };
        let big = vec![b'z'; 64 * 1024];
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            Entry {
                name: "bodies/1-res",
                data: &big,
                declared: Some(5),
            },
        ]);
        let path = write_file(tmp.path(), "d.aemutraffic", &zip);
        assert!(matches!(
            load_capped(&path, tmp.path().join("s2"), &caps, StoreLimits::default()),
            Err(SessionError::TooLarge(_) | SessionError::Corrupt(_))
        ));
        // The total cap counts every entry.
        let caps = Caps {
            total: 1024,
            ..Caps::default()
        };
        let body = vec![b'y'; 2048];
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/1-res", &body),
        ]);
        let path = write_file(tmp.path(), "e.aemutraffic", &zip);
        assert!(matches!(
            load_capped(&path, tmp.path().join("s3"), &caps, StoreLimits::default()),
            Err(SessionError::TooLarge(_))
        ));
        // Too many entries.
        let caps = Caps {
            entries: 3,
            ..Caps::default()
        };
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/1-res", b"a"),
            e("bodies/1-req", b"b"),
        ]);
        let path = write_file(tmp.path(), "f.aemutraffic", &zip);
        assert!(matches!(
            load_capped(&path, tmp.path().join("s4"), &caps, StoreLimits::default()),
            Err(SessionError::TooLarge(_))
        ));
        assert_eq!(
            tree(tmp.path())
                .iter()
                .filter(|n| n.starts_with('s'))
                .count(),
            0
        );
    }

    #[test]
    fn oversize_json_line_is_skipped_and_counted() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(1);
        let mut huge = record(2);
        huge.res_headers = vec![header("x-pad", &vec![b'p'; 1024 * 1024])];
        let flows = format!(
            "{}\n{}\n{}\n",
            line(&record(1)),
            line(&huge),
            line(&record(3))
        );
        let zip = raw_zip(&[e(MANIFEST, m.as_bytes()), e(FLOWS, flows.as_bytes())]);
        let path = write_file(tmp.path(), "lines.aemutraffic", &zip);
        let (store, report) = load(&path, tmp.path()).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 2,
                skipped: 1,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        let paths: Vec<_> = rows(&store).into_iter().map(|r| r.path).collect();
        assert_eq!(paths, ["/1", "/3"]);
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn bad_json_line_is_skipped_and_counted() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(1);
        let mut long_url = record(4);
        long_url.path = format!("/{}", "a".repeat(20_000));
        let mut long_pkg = record(5);
        long_pkg.package = Some("p".repeat(300));
        let mut many = record(6);
        many.req_headers = (0..201).map(|i| header(&format!("h{i}"), b"v")).collect();
        let mut dup = record(1);
        dup.path = "/dup".into();
        let flows = [
            line(&record(1)),
            "{not json".to_string(),
            "[]".to_string(),
            "\u{0}\u{1}".to_string(),
            line(&long_url),
            line(&long_pkg),
            line(&many),
            line(&dup),
            String::new(),
            line(&record(2)),
        ]
        .join("\n");
        let zip = raw_zip(&[e(MANIFEST, m.as_bytes()), e(FLOWS, flows.as_bytes())]);
        let path = write_file(tmp.path(), "bad.aemutraffic", &zip);
        let (store, report) = load(&path, tmp.path()).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 2,
                skipped: 7,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        let paths: Vec<_> = rows(&store).into_iter().map(|r| r.path).collect();
        assert_eq!(paths, ["/1", "/2"]);
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn not_a_zip_is_not_a_session() {
        let tmp = tempfile::tempdir().unwrap();
        for (name, bytes) in [
            ("text.aemutraffic", b"just some text\n".to_vec()),
            ("empty.aemutraffic", Vec::new()),
            ("pk.aemutraffic", b"PK\x03\x04garbage".to_vec()),
        ] {
            let path = write_file(tmp.path(), name, &bytes);
            assert!(
                matches!(load(&path, tmp.path()), Err(SessionError::NotASession)),
                "{name}"
            );
        }
        // A zip without a manifest, a manifest that isn't JSON.
        let flows = line(&record(1));
        let zip = raw_zip(&[e(FLOWS, flows.as_bytes())]);
        let path = write_file(tmp.path(), "nomanifest.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::NotASession)
        ));
        let zip = raw_zip(&[e(MANIFEST, b"<xml/>"), e(FLOWS, flows.as_bytes())]);
        let path = write_file(tmp.path(), "xml.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::NotASession)
        ));
        // A folder.
        assert!(matches!(
            load(tmp.path(), tmp.path()),
            Err(SessionError::NotASession)
        ));
        // A missing file.
        assert!(matches!(
            load(&tmp.path().join("missing"), tmp.path()),
            Err(SessionError::Io(_))
        ));
        // A manifest without the flow list.
        let m = manifest(1);
        let zip = raw_zip(&[e(MANIFEST, m.as_bytes())]);
        let path = write_file(tmp.path(), "noflows.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::Corrupt(_))
        ));
        assert!(!tmp.path().join("spill").exists());
    }

    #[test]
    fn loaded_store_is_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, _live, _) = saved(tmp.path());
        let (store, _) = load(&dest, tmp.path()).unwrap();
        assert!(store.read_only());
        let before = rows(&store);
        let version = store.version();
        let id = store.begin(new_flow("GET", "/new"), vec![]);
        assert!(store.detail(id).is_none());
        let first = before[0].id;
        store.respond(first, 500, vec![]);
        store.finish(first, FlowState::Error("x".into()));
        store.set_package_for_conn("Pixel_Research", 7, "com.other".into());
        let mut sink = store.body_sink(first, Side::Request);
        sink.write(b"more");
        sink.close();
        store.clear();
        assert_eq!(store.version(), version);
        let after = rows(&store);
        assert_eq!(after.len(), before.len());
        assert_eq!(after[0].status, before[0].status);
        assert_eq!(after[0].state, before[0].state);
        assert_eq!(after[0].package, before[0].package);
        assert!(body_of(&store, first, Side::Request).is_empty());
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn loaded_session_keeps_the_store_budgets() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, _live, _) = saved(tmp.path());
        // Two flows at most: the third and fourth are skipped.
        let limits = StoreLimits {
            max_flows: 2,
            ..StoreLimits::default()
        };
        let (store, report) =
            load_capped(&dest, tmp.path().join("s1"), &Caps::default(), limits).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 2,
                skipped: 2,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        assert!(store.shutdown(WAIT));
        // No spill disk: the 300 KiB body can't be kept (cut, counted).
        let limits = StoreLimits {
            max_spill_total: 1024,
            ..StoreLimits::default()
        };
        let (store, report) =
            load_capped(&dest, tmp.path().join("s2"), &Caps::default(), limits).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 4,
                skipped: 1,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        let post = rows(&store)[1].id;
        let d = store.detail(post).unwrap();
        assert!(d.req_body.truncated);
        assert!(d.req_body.len < big_body().len() as u64);
        assert!(store.shutdown(WAIT));
    }

    /// xorshift64: fixed seed, no dependency.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    #[test]
    fn random_bytes_never_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, _live, _) = saved(tmp.path());
        let valid = std::fs::read(&dest).unwrap();
        // The saved list, to mutate inside a well-formed zip (whose CRCs
        // match), so the JSON lines and the import see the damage.
        let list = {
            let mut zip = zip::ZipArchive::new(std::fs::File::open(&dest).unwrap()).unwrap();
            let mut s = Vec::new();
            zip.by_name(FLOWS).unwrap().read_to_end(&mut s).unwrap();
            s
        };
        let m = manifest(3);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let path = tmp.path().join("fuzz.aemutraffic");
        let (mut loaded, mut inner_loaded) = (0, 0);
        for i in 0..10_000 {
            let inner = i % 3 == 2;
            let bytes = if inner {
                let mut l = list.clone();
                for _ in 0..1 + rng.below(16) {
                    let at = rng.below(l.len());
                    l[at] = match rng.below(4) {
                        0 => b'"',
                        1 => b'\n',
                        2 => b'9',
                        _ => rng.next() as u8,
                    };
                }
                let body = (0..rng.below(64))
                    .map(|_| rng.next() as u8)
                    .collect::<Vec<_>>();
                let name = [
                    "bodies/1-res",
                    "bodies/2-req",
                    "bodies/3-res",
                    "bodies/1-req",
                    "bodies/4-req-orig",
                    "bodies/4-res-orig",
                    "bodies/1-req-orig",
                    "bodies/4-req-origx",
                ][rng.below(8)];
                let orig = (0..rng.below(64))
                    .map(|_| rng.next() as u8)
                    .collect::<Vec<_>>();
                // Trace entries: good and bad names, damaged lines.
                let trace = [
                    "traces/a.json",
                    "traces/a.jsonl",
                    "traces/b-2.jsonl",
                    "traces/../a.json",
                    "traces/A.jsonl",
                    "traces/a.jsonl/x",
                    "traces/.json",
                    "traces/b-2.json",
                ][rng.below(8)];
                let mut events = b"{\"at_ms\":1}\n{\"x\":2}\n\n".to_vec();
                for _ in 0..rng.below(8) {
                    let at = rng.below(events.len());
                    events[at] = rng.next() as u8;
                }
                events.extend((0..rng.below(64)).map(|_| rng.next() as u8));
                raw_zip(&[
                    e(MANIFEST, m.as_bytes()),
                    e(FLOWS, &l),
                    e(name, &body),
                    e("bodies/4-res-orig", &orig),
                    e("traces/a.json", b"{}"),
                    e(trace, &events),
                ])
            } else if i % 3 == 0 {
                let len = rng.below(4096);
                let mut b: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                // Some start like a zip, some end like one.
                if i % 6 == 0 && b.len() >= 4 {
                    b[..4].copy_from_slice(b"PK\x03\x04");
                }
                if i % 10 == 0 {
                    b.extend_from_slice(&valid[valid.len() - 22..]);
                }
                b
            } else {
                let mut b = valid.clone();
                match rng.below(3) {
                    0 => {
                        for _ in 0..1 + rng.below(8) {
                            let at = rng.below(b.len());
                            b[at] = rng.next() as u8;
                        }
                    }
                    1 => b.truncate(rng.below(b.len())),
                    _ => {
                        let at = rng.below(b.len());
                        let n = rng.below(64);
                        let junk: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                        b.splice(at..at, junk);
                    }
                }
                b
            };
            std::fs::write(&path, &bytes).unwrap();
            let spill = tmp.path().join(format!("fuzz-{i}"));
            if let Ok((store, report)) = load_session(&path, spill) {
                loaded += 1;
                inner_loaded += usize::from(inner);
                assert_eq!(report.flows, store.ids().len());
                for a in &report.attachments {
                    assert!(is_attachment_name(&a.name), "{a:?}");
                    assert!(a.jsonl.len() <= MAX_ATTACHMENT_BYTES, "{a:?}");
                }
                assert!(store.shutdown(WAIT));
            }
        }
        // A damaged list still loads (what parses is kept); a damaged zip
        // mostly doesn't (its CRCs catch it).
        assert!(inner_loaded > 1000, "{inner_loaded}");
        assert!(loaded < 10_000, "{loaded}");
    }

    /// A zip64 end (record, locator, end record) declaring `entries`, with
    /// the central directory at `cd_offset` of `cd_size` bytes; the record
    /// starts at `at`.
    fn zip64_end(at: u64, entries: u64, cd_size: u64, cd_offset: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&EOCD64_SIG);
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&entries.to_le_bytes());
        out.extend_from_slice(&entries.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&LOCATOR_SIG);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn huge_declared_entry_count_is_refused_before_the_zip_crate() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(1);
        let flows = line(&record(1));
        // A real session whose end says 85 million entries (zip64).
        let mut zip = raw_zip(&[e(MANIFEST, m.as_bytes()), e(FLOWS, flows.as_bytes())]);
        let eocd = zip.split_off(zip.len() - EOCD_LEN);
        let (cd_size, cd_offset) = (le_u32(&eocd, 12), le_u32(&eocd, 16));
        let at = zip.len() as u64;
        zip.extend_from_slice(&zip64_end(at, 85_000_000, cd_size, cd_offset));
        let path = write_file(tmp.path(), "count.aemutraffic", &zip);
        let started = std::time::Instant::now();
        let err = load(&path, tmp.path()).unwrap_err();
        assert!(
            matches!(err, SessionError::TooLarge("the number of entries")),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!tmp.path().join("spill").exists());
    }

    /// The case the zip crate would really reserve memory for: a sparse
    /// 3.9 GB file whose zip64 end sits after 85 million × 46 bytes.
    #[cfg(unix)]
    #[test]
    fn sparse_file_declaring_85_million_entries_is_refused_quickly() {
        use std::io::{Seek as _, SeekFrom};
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sparse.aemutraffic");
        let n: u64 = 85_000_000;
        let at = n * 46;
        let mut f = std::fs::File::create(&path).unwrap();
        f.set_len(at).unwrap();
        f.seek(SeekFrom::Start(at)).unwrap();
        f.write_all(&zip64_end(at, n, at, 0)).unwrap();
        drop(f);
        let started = std::time::Instant::now();
        let err = load(&path, tmp.path()).unwrap_err();
        assert!(
            matches!(err, SessionError::TooLarge("the number of entries")),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn oversized_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, _live, _) = saved(tmp.path());
        let size = std::fs::metadata(&dest).unwrap().len();
        let caps = Caps {
            file: size - 1,
            ..Caps::default()
        };
        assert!(matches!(
            load_capped(&dest, tmp.path().join("s"), &caps, StoreLimits::default()),
            Err(SessionError::TooLarge("the file"))
        ));
        // The default cap, on a sparse file just over it.
        #[cfg(unix)]
        {
            let big = tmp.path().join("big.aemutraffic");
            let f = std::fs::File::create(&big).unwrap();
            f.set_len(Caps::default().file + 1).unwrap();
            drop(f);
            assert!(matches!(
                load(&big, tmp.path()),
                Err(SessionError::TooLarge("the file"))
            ));
        }
        // Under the caps it still loads.
        let (store, report) = load(&dest, tmp.path()).unwrap();
        assert_eq!(report.flows, 4);
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn a_zip64_session_still_loads() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("z64.aemutraffic");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .large_file(true);
        zip.start_file(MANIFEST, opts).unwrap();
        zip.write_all(manifest(1).as_bytes()).unwrap();
        zip.start_file(FLOWS, opts).unwrap();
        zip.write_all(line(&record(1)).as_bytes()).unwrap();
        zip.start_file("bodies/1-res", opts).unwrap();
        zip.write_all(b"hello").unwrap();
        zip.finish().unwrap();
        let (store, report) = load(&path, tmp.path()).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 1,
                skipped: 0,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn decoding_in_a_loaded_session_never_drops_flows() {
        let tmp = tempfile::tempdir().unwrap();
        let live = FlowStore::new(tmp.path().join("live"), StoreLimits::default());
        // An older flow with a 200 KiB body, a newer one with a gzip body
        // that inflates to 100 KiB.
        let old = live.begin(new_flow("POST", "/old"), vec![]);
        let mut sink = live.body_sink(old, Side::Request);
        sink.write(&vec![7u8; 200 * 1024]);
        sink.close();
        let gz = {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&vec![0u8; 100 * 1024]).unwrap();
            enc.finish().unwrap()
        };
        let new = live.begin(new_flow("GET", "/new"), vec![]);
        live.respond(new, 200, vec![header("content-encoding", b"gzip")]);
        let mut sink = live.body_sink(new, Side::Response);
        sink.write(&gz);
        sink.close();
        live.sync();
        let dest = tmp.path().join("gz.aemutraffic");
        save_session(&live, &live.ids(), &dest, "0.3.0").unwrap();
        // The older body spills and fills the disk budget but for 10 KiB.
        let limits = StoreLimits {
            mem_body: 1024,
            max_spill_total: 210 * 1024,
            ..StoreLimits::default()
        };
        let (store, report) =
            load_capped(&dest, tmp.path().join("s"), &Caps::default(), limits).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 2,
                skipped: 0,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        let ids = store.ids();
        let raw = body_of(&store, ids[1], Side::Response);
        store
            .store_decoded(
                ids[1],
                Side::Response,
                flate2::read::GzDecoder::new(&raw[..]),
            )
            .unwrap();
        assert_eq!(store.ids(), ids, "no flow of a loaded session goes");
        assert_eq!(store.dropped(), 0);
        let d = store.detail(ids[1]).unwrap();
        let (len, cut) = d.res_body.decoded.unwrap();
        assert!(cut && len <= 10 * 1024, "{len} {cut}");
        assert_eq!(body_of(&store, ids[0], Side::Request).len(), 200 * 1024);
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn save_fails_when_a_body_cannot_be_read() {
        let tmp = tempfile::tempdir().unwrap();
        let (store, ids) = sample_store(tmp.path());
        // Shut down (its spill folder, with the 300 KiB body, is gone).
        assert!(store.shutdown(WAIT));
        let dest = tmp.path().join("short.aemutraffic");
        let err = save_session(&store, &ids, &dest, "0.3.0").unwrap_err();
        assert!(matches!(err, SessionError::Io(_)), "{err:?}");
        assert!(!dest.exists(), "the partial file is removed");
    }

    #[test]
    fn record_debug_hides_values_and_query() {
        let mut r = record(1);
        r.path = "/login?token=QUERYSECRET".into();
        r.req_headers = vec![header("authorization", b"Bearer HEADERSECRET")]; // secret-scan:allow
        r.state = FlowState::Error("ERRSECRET".into());
        let text = format!("{r:?}");
        assert!(text.contains("/login"));
        for secret in ["QUERYSECRET", "HEADERSECRET", "ERRSECRET"] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    /// The names of a saved file's entries.
    fn entry_names(path: &Path) -> Vec<String> {
        let zip = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
        zip.file_names()
            .filter_map(Result::ok)
            .map(|n| n.to_string())
            .collect()
    }

    #[test]
    fn v2_roundtrips_edits_originals_and_trailers() {
        let tmp = tempfile::tempdir().unwrap();
        let (dest, live, ids) = saved(tmp.path());
        let names = entry_names(&dest);
        let edited = ids[3].0;
        assert!(
            names.contains(&format!("bodies/{edited}-req-orig")),
            "{names:?}"
        );
        assert!(
            !names.contains(&format!("bodies/{edited}-res-orig")),
            "no body was kept: {names:?}"
        );
        let manifest: serde_json::Value = {
            let mut zip = zip::ZipArchive::new(std::fs::File::open(&dest).unwrap()).unwrap();
            let mut text = String::new();
            zip.by_name(MANIFEST)
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            serde_json::from_str(&text).unwrap()
        };
        assert_eq!(manifest["version"], 2, "no traces: format 2");
        assert_eq!(SESSION_VERSION, 3);

        let (loaded, report) = load(&dest, tmp.path()).unwrap();
        assert_eq!(report.skipped, 0);
        let new = rows(&loaded);
        let (old, new) = (
            live.detail(ids[3]).unwrap(),
            loaded.detail(new[3].id).unwrap(),
        );
        assert_eq!(new.summary.origin, Origin::Repeater);
        assert_eq!(new.summary.req_edit, old.summary.req_edit);
        assert_eq!(new.summary.res_edit, old.summary.res_edit);
        assert!(new.summary.req_edit.rules && new.summary.req_edit.hand);
        assert_eq!(new.summary.path, "/grpc.Service/Edited");
        assert_eq!(new.summary.status, Some(500));
        assert_eq!(new.req_original, old.req_original);
        assert_eq!(
            new.req_original.as_ref().and_then(|o| o.body.clone()),
            Some(vec![0, 1, 2, 0xff])
        );
        assert_eq!(new.res_original, old.res_original);
        assert!(new.res_original.as_ref().is_some_and(|o| o.body.is_none()));
        assert_eq!(new.rules_applied, vec!["strip-auth", "rename"]);
        assert_eq!(new.req_hold, Some(HoldOutcome::Edited));
        assert_eq!(new.res_hold, Some(HoldOutcome::AutoForwarded));
        assert_eq!(new.trailers, vec![header("grpc-status", b"0")]);
        assert_eq!(
            body_of(&loaded, new.summary.id, Side::Request),
            b"edited body"
        );
        // Unedited flows load with the defaults.
        let plain = loaded.detail(rows(&loaded)[0].id).unwrap();
        assert_eq!(plain.summary.origin, Origin::Device);
        assert!(!plain.summary.req_edit.is_edited() && plain.req_original.is_none());
        assert!(loaded.shutdown(WAIT));
    }

    #[test]
    fn v1_file_still_loads_with_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        // A line exactly as the 1.0.0 code wrote it: none of the new fields.
        let mut value = serde_json::to_value(record(1)).unwrap();
        let obj = value.as_object_mut().unwrap();
        for key in [
            "origin",
            "req_edit",
            "res_edit",
            "req_original",
            "res_original",
            "rules_applied",
            "req_hold",
            "res_hold",
            "trailers",
        ] {
            assert!(obj.remove(key).is_some(), "{key}");
        }
        let flows = serde_json::to_string(&value).unwrap();
        let m = manifest(1);
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/1-res", b"hello"),
        ]);
        let path = write_file(tmp.path(), "v1.aemutraffic", &zip);
        let (store, report) = load(&path, tmp.path()).unwrap();
        assert_eq!(
            report,
            LoadReport {
                flows: 1,
                skipped: 0,
                attachments: vec![],
                trace_lines_skipped: 0,
            }
        );
        let d = store.detail(store.ids()[0]).unwrap();
        assert_eq!(d.summary.origin, Origin::Device);
        assert_eq!(d.summary.req_edit, EditMark::default());
        assert_eq!(d.summary.res_edit, EditMark::default());
        assert!(d.req_original.is_none() && d.res_original.is_none());
        assert!(d.rules_applied.is_empty() && d.trailers.is_empty());
        assert!(d.req_hold.is_none() && d.res_hold.is_none());
        assert_eq!(body_of(&store, d.summary.id, Side::Response), b"hello");
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn session_without_app_source_reads_as_inferred() {
        let tmp = tempfile::tempdir().unwrap();
        // An inferred flow is written without the field (as 1.4.0 writes
        // it), and a line without it reads as inferred.
        let inferred = line(&record(1));
        assert!(!inferred.contains("app_source"), "{inferred}");
        // A redirect's flow carries it, and it survives the round trip.
        let mut redirected = record(2);
        redirected.app_source = AppSource::Redirect;
        let redirected = line(&redirected);
        assert!(redirected.contains("\"app_source\":\"redirect\""));
        let flows = format!("{inferred}\n{redirected}\n");
        let m = manifest(2);
        let zip = raw_zip(&[e(MANIFEST, m.as_bytes()), e(FLOWS, flows.as_bytes())]);
        let path = write_file(tmp.path(), "sources.aemutraffic", &zip);
        let (store, report) = load(&path, tmp.path()).unwrap();
        assert_eq!(report.flows, 2);
        let sources: Vec<(String, AppSource)> = rows(&store)
            .into_iter()
            .map(|r| (r.path, r.app_source))
            .collect();
        assert_eq!(
            sources,
            vec![
                ("/1".to_owned(), AppSource::Inferred),
                ("/2".to_owned(), AppSource::Redirect)
            ]
        );
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn v4_is_refused_naming_the_version() {
        let tmp = tempfile::tempdir().unwrap();
        let flows = line(&record(1));
        let m = manifest(4);
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("traces/a.json", b"{}"),
            e("traces/a.jsonl", b""),
        ]);
        let path = write_file(tmp.path(), "v4.aemutraffic", &zip);
        let err = load(&path, tmp.path()).unwrap_err();
        assert!(matches!(err, SessionError::NewerVersion(4)), "{err:?}");
        assert!(err.to_string().contains("version 4"), "{err}");
        assert!(!tmp.path().join("spill").exists(), "no store was made");
    }

    fn edited_record(id: u64) -> FlowRecord {
        let mut r = record(id);
        r.req_edit = EditMark {
            rules: false,
            hand: true,
        };
        r.req_original = Some(Original {
            body_changed: false,
            head: "GET / HTTP/1.1\r\n\r\n".into(),
            body: None,
        });
        r
    }

    #[test]
    fn original_body_entry_over_cap_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(2);
        let flows = line(&edited_record(1));
        // Honest size, one byte over the 1 MiB cap.
        let big = vec![b'o'; MAX_EDIT_BODY + 1];
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/1-req-orig", &big),
        ]);
        let path = write_file(tmp.path(), "a.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::TooLarge(_))
        ));
        // A declared size that lies small: reading stops at the cap.
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            Entry {
                name: "bodies/1-req-orig",
                data: &big,
                declared: Some(4),
            },
        ]);
        let path = write_file(tmp.path(), "b.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::TooLarge(_) | SessionError::Corrupt(_))
        ));
        // One that declares 10 GiB.
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            Entry {
                name: "bodies/1-req-orig",
                data: b"x",
                declared: Some(10 * 1024 * 1024 * 1024),
            },
        ]);
        let path = write_file(tmp.path(), "c.aemutraffic", &zip);
        assert!(matches!(
            load(&path, tmp.path()),
            Err(SessionError::TooLarge(_))
        ));
        // At the cap it loads.
        let fits = vec![b'o'; MAX_EDIT_BODY];
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/1-req-orig", &fits),
        ]);
        let path = write_file(tmp.path(), "d.aemutraffic", &zip);
        let (store, report) = load_session(&path, tmp.path().join("s-ok")).unwrap();
        assert_eq!(report.skipped, 0);
        let d = store.detail(store.ids()[0]).unwrap();
        assert_eq!(
            d.req_original.and_then(|o| o.body).map(|b| b.len()),
            Some(MAX_EDIT_BODY)
        );
        assert!(store.shutdown(WAIT));
        // The total cap counts original bodies too.
        let caps = Caps {
            total: 4096,
            ..Caps::default()
        };
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/1-req-orig", &[b'o'; 8192]),
        ]);
        let path = write_file(tmp.path(), "e.aemutraffic", &zip);
        assert!(matches!(
            load_capped(&path, tmp.path().join("s-e"), &caps, StoreLimits::default()),
            Err(SessionError::TooLarge(_))
        ));
    }

    #[test]
    fn originals_of_dropped_records_do_not_use_the_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(2);
        let mut long_head = edited_record(4);
        long_head.req_original = Some(Original {
            body_changed: false,
            head: "h".repeat(200 * 1024),
            body: None,
        });
        let flows = [
            line(&long_head),
            line(&edited_record(1)),
            line(&edited_record(1)),
            line(&edited_record(5)),
        ]
        .join("\n");
        let body = vec![b'o'; 600 * 1024];
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/4-req-orig", &body),
            e("bodies/1-req-orig", &body),
            e("bodies/5-req-orig", &body),
        ]);
        let path = write_file(tmp.path(), "a.aemutraffic", &zip);
        // Room for the records and two bodies: the over-cap record's and
        // the repeated id's would otherwise take it.
        let limits = StoreLimits {
            max_meta: 1536 * 1024,
            ..StoreLimits::default()
        };
        let (store, report) =
            load_capped(&path, tmp.path().join("s"), &Caps::default(), limits).unwrap();
        assert_eq!(report.flows, 2, "{report:?}");
        let with_body = store
            .ids()
            .into_iter()
            .filter_map(|id| store.detail(id).unwrap().req_original)
            .filter(|o| o.body.is_some())
            .count();
        assert_eq!(with_body, 2);
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn loaded_originals_and_trailers_keep_the_budgets() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(2);
        // Records over the new caps are skipped and counted.
        let mut many_trailers = record(2);
        many_trailers.trailers = (0..65).map(|i| header(&format!("t{i}"), b"v")).collect();
        let mut many_rules = record(3);
        many_rules.rules_applied = (0..17).map(|i| format!("r{i}")).collect();
        let mut long_head = edited_record(4);
        long_head.req_original = Some(Original {
            body_changed: false,
            head: "h".repeat(200 * 1024),
            body: None,
        });
        let flows = [
            line(&edited_record(1)),
            line(&many_trailers),
            line(&many_rules),
            line(&long_head),
            line(&edited_record(5)),
            line(&edited_record(6)),
        ]
        .join("\n");
        let body = vec![b'o'; 600 * 1024];
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("bodies/1-req-orig", &body),
            e("bodies/5-req-orig", &body),
            e("bodies/6-req-orig", &body),
            // No original in the record: the entry is ignored.
            e("bodies/2-req-orig", b"stray"),
        ]);
        let path = write_file(tmp.path(), "a.aemutraffic", &zip);
        // 1.5 MiB of metadata: the records (the 200 KiB head counts while
        // reading) and two of the three 600 KiB original bodies fit.
        let limits = StoreLimits {
            max_meta: 1536 * 1024,
            ..StoreLimits::default()
        };
        let (store, report) =
            load_capped(&path, tmp.path().join("s"), &Caps::default(), limits).unwrap();
        assert_eq!(report.flows, 3, "{report:?}");
        assert!(report.skipped >= 4, "{report:?}");
        let kept: Vec<_> = store
            .ids()
            .into_iter()
            .map(|id| store.detail(id).unwrap())
            .collect();
        let with_body = kept
            .iter()
            .filter(|d| d.req_original.as_ref().is_some_and(|o| o.body.is_some()))
            .count();
        assert_eq!(with_body, 2);
        assert!(kept.iter().all(|d| d.req_original.is_some()), "heads stay");
        assert!(store.shutdown(WAIT));
    }

    fn ws_line(kind: &str, len: u64, data: &[u8]) -> String {
        use base64::Engine as _;
        format!(
            "{{\"at\":\"2026-12-16T10:00:00.5Z\",\"dir\":\"to_client\",\"kind\":\"{kind}\",\"len\":{len},\"data\":\"{}\"}}",
            base64::engine::general_purpose::STANDARD.encode(data)
        )
    }

    #[test]
    fn ws_entry_lines_are_checked_one_by_one() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(2);
        let mut rec = record(1);
        rec.scheme = "wss".into();
        rec.ws_messages = 9;
        let flows = format!("{}\n", line(&rec));
        let too_long = vec![b'x'; MAX_WS_MESSAGE_KEPT + 1];
        let ws = [
            ws_line("text", 5, b"hello"),
            "not json".to_string(),
            ws_line("frame", 1, b"x"),
            // More kept than the message's size.
            ws_line("binary", 1, b"xy"),
            ws_line("binary", too_long.len() as u64, &too_long),
            String::new(),
            ws_line("close", 2, b""),
        ]
        .join("\n");
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("ws/1.jsonl", ws.as_bytes()),
        ]);
        let path = write_file(tmp.path(), "ws.aemutraffic", &zip);
        let (store, report) = load(&path, tmp.path()).unwrap();
        assert_eq!(report.skipped, 4);
        let id = store.ids()[0];
        let page = store.ws_page(id, 0, 100);
        assert_eq!(page.kept, 2);
        assert_eq!((page.total, page.dropped), (9, 7));
        assert_eq!(page.messages[0].kind, WsKind::Text);
        assert_eq!(page.messages[0].data, b"hello");
        assert_eq!(page.messages[1].kind, WsKind::Close(None));
        assert_eq!(rows(&store)[0].ws_messages, 9);
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn ws_entry_over_its_cap_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(2);
        let flows = format!("{}\n", line(&record(1)));
        let ws = format!("{}\n", ws_line("text", 5, b"hello")).repeat(10);
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("ws/1.jsonl", ws.as_bytes()),
        ]);
        let path = write_file(tmp.path(), "big.aemutraffic", &zip);
        let caps = Caps {
            ws: 64,
            ..Caps::default()
        };
        assert!(matches!(
            load_capped(&path, tmp.path().join("s"), &caps, StoreLimits::default()),
            Err(SessionError::TooLarge(_))
        ));
        // Within the cap it loads.
        let (store, _) = load(&path, tmp.path()).unwrap();
        assert_eq!(store.ws_page(store.ids()[0], 0, 100).kept, 10);
        assert!(store.shutdown(WAIT));
    }

    #[test]
    fn ws_entries_are_ours_only_by_exact_name() {
        assert!(is_our_name(b"ws/1.jsonl"));
        assert!(is_our_name(b"ws/18446744073709551615.jsonl"));
        for name in [
            &b"ws/01.jsonl"[..],
            b"ws/1.json",
            b"ws/../1.jsonl",
            b"ws/.jsonl",
            b"ws/1.jsonl/x",
            b"/ws/1.jsonl",
            b"ws/-1.jsonl",
        ] {
            assert!(!is_our_name(name), "{}", String::from_utf8_lossy(name));
        }
    }

    fn attachment(name: &str, lines: &[&str]) -> Attachment {
        let mut jsonl = Vec::new();
        for l in lines {
            jsonl.extend_from_slice(l.as_bytes());
            jsonl.push(b'\n');
        }
        Attachment {
            name: name.into(),
            meta: format!("{{\"package\":\"com.example\",\"of\":\"{name}\"}}").into_bytes(),
            jsonl,
        }
    }

    fn manifest_version(path: &Path) -> serde_json::Value {
        let mut zip = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
        let mut text = String::new();
        zip.by_name(MANIFEST)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        serde_json::from_str::<serde_json::Value>(&text).unwrap()["version"].clone()
    }

    #[test]
    fn v3_roundtrips_flows_and_traces() {
        let tmp = tempfile::tempdir().unwrap();
        let (live, ids) = sample_store_v2(tmp.path());
        let long = "x".repeat(MAX_ATTACHMENT_LINE + 1);
        let fits = "y".repeat(MAX_ATTACHMENT_LINE);
        let a = attachment(
            "com-example-crypto-20261217-090807",
            &["{\"a\":1}", "{\"a\":2}"],
        );
        let b = attachment("b-2", &["{\"b\":1}", &long, "", &fits]);
        let dest = tmp.path().join("t.aemutraffic");
        save_session_with(&live, &ids, &dest, "1.2.0", &[a.clone(), b.clone()]).unwrap();
        assert_eq!(SESSION_VERSION, 3);
        assert_eq!(manifest_version(&dest), 3);
        let names = entry_names(&dest);
        for n in [
            "traces/com-example-crypto-20261217-090807.json",
            "traces/com-example-crypto-20261217-090807.jsonl",
            "traces/b-2.json",
            "traces/b-2.jsonl",
        ] {
            assert!(names.iter().any(|x| x == n), "{n}: {names:?}");
        }

        let (loaded, report) = load(&dest, tmp.path()).unwrap();
        assert_eq!((report.flows, report.skipped), (4, 0), "{report:?}");
        // The line over 64 KiB is left out and counted; the one at the cap
        // and the others stay, blank lines passed over.
        assert_eq!(report.trace_lines_skipped, 1);
        let fits_line = format!("{fits}\n");
        let want_b = Attachment {
            jsonl: [b"{\"b\":1}\n".as_slice(), fits_line.as_bytes()].concat(),
            ..b
        };
        assert_eq!(report.attachments, vec![a, want_b]);
        assert_eq!(rows(&loaded).len(), 4);
        // `Debug` shows the name and sizes, never the content.
        let dbg = format!("{:?}", report.attachments[0]);
        assert!(
            dbg.contains("com-example-crypto") && dbg.contains("16"),
            "{dbg}"
        );
        assert!(!dbg.contains("\"a\""), "{dbg}");
        assert!(loaded.shutdown(WAIT));

        // Without attachments nothing is written under traces/.
        let plain = tmp.path().join("plain.aemutraffic");
        save_session(&live, &ids, &plain, "1.2.0").unwrap();
        assert!(!entry_names(&plain).iter().any(|n| n.starts_with("traces/")));
        let (loaded, report) = load(&plain, tmp.path().join("p").as_path()).unwrap();
        assert!(report.attachments.is_empty());
        assert!(loaded.shutdown(WAIT));
    }

    #[test]
    fn session_without_traces_is_saved_as_v2() {
        let tmp = tempfile::tempdir().unwrap();
        let (live, ids) = sample_store_v2(tmp.path());
        // No attachments: the lowest format that holds it, so 1.1.0 opens it.
        let plain = tmp.path().join("plain.aemutraffic");
        save_session(&live, &ids, &plain, "1.2.0").unwrap();
        assert_eq!(manifest_version(&plain), 2);
        let empty = tmp.path().join("empty.aemutraffic");
        save_session_with(&live, &ids, &empty, "1.2.0", &[]).unwrap();
        assert_eq!(manifest_version(&empty), 2);
        let (loaded, report) = load(&plain, tmp.path()).unwrap();
        assert_eq!((report.flows, report.skipped), (4, 0));
        assert!(loaded.shutdown(WAIT));
        // With traces: format 3.
        let traced = tmp.path().join("traced.aemutraffic");
        save_session_with(&live, &ids, &traced, "1.2.0", &[attachment("a", &["{}"])]).unwrap();
        assert_eq!(manifest_version(&traced), 3);
    }

    #[test]
    fn v1_and_v2_files_still_open_without_traces() {
        let tmp = tempfile::tempdir().unwrap();
        let flows = line(&record(1));
        for version in [1, 2] {
            let m = manifest(version);
            // Trace entries in an older file are not read, only counted.
            let zip = raw_zip(&[
                e(MANIFEST, m.as_bytes()),
                e(FLOWS, flows.as_bytes()),
                e("bodies/1-res", b"hello"),
                e("traces/a.json", b"{}"),
                e("traces/a.jsonl", b"{}\n"),
            ]);
            let path = write_file(tmp.path(), &format!("v{version}.aemutraffic"), &zip);
            let spill = tmp.path().join(format!("s{version}"));
            let (store, report) = load_session(&path, spill).unwrap();
            assert_eq!(
                report,
                LoadReport {
                    flows: 1,
                    skipped: 2,
                    attachments: vec![],
                    trace_lines_skipped: 0,
                },
                "v{version}"
            );
            assert_eq!(body_of(&store, store.ids()[0], Side::Response), b"hello");
            assert!(store.shutdown(WAIT));
        }
    }

    #[test]
    fn attachment_name_with_dot_dot_is_ignored() {
        assert!(is_our_name(b"traces/a.json"));
        assert!(is_our_name(b"traces/a.jsonl"));
        let long = format!("traces/{}.json", "a".repeat(64));
        assert!(is_our_name(long.as_bytes()));
        let too_long = format!("traces/{}.json", "a".repeat(65));
        for name in [
            &b"traces/../a.json"[..],
            b"traces/..json",
            b"traces/...jsonl",
            b"traces/.json",
            b"traces/a/../b.json",
            b"traces/a/b.json",
            b"traces/A.json",
            b"traces/a_b.json",
            b"traces/a.b.json",
            b"traces/a.json/x",
            b"traces/a.jsonx",
            b"traces/a.JSON",
            b"/traces/a.json",
            b"traces\\a.json",
            b"traces/a .json",
            b"traces/\xc3\xa4.json",
            b"traces/a",
            too_long.as_bytes(),
        ] {
            assert!(!is_our_name(name), "{}", String::from_utf8_lossy(name));
        }

        // In a file: the bad names are never read, only counted.
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let m = manifest(3);
        let flows = line(&record(1));
        let zip = raw_zip(&[
            e(MANIFEST, m.as_bytes()),
            e(FLOWS, flows.as_bytes()),
            e("traces/../evil.json", b"{}"),
            e("traces/../evil.jsonl", b"{}\n"),
            e("traces/a/../b.json", b"{}"),
            e("traces/ok.json", b"{\"m\":1}"),
            e("traces/ok.jsonl", b"{\"e\":1}\n"),
            // Events without their details are left out (counted).
            e("traces/lonely.jsonl", b"{\"e\":2}\n"),
            // Details without events: a trace with none.
            e("traces/empty.json", b"{\"m\":2}"),
        ]);
        let path = write_file(tmp.path(), "names.aemutraffic", &zip);
        let (store, report) = load_session(&path, work.join("spill")).unwrap();
        assert_eq!(report.skipped, 4, "{report:?}");
        assert_eq!(
            report.attachments,
            vec![
                Attachment {
                    name: "ok".into(),
                    meta: b"{\"m\":1}".to_vec(),
                    jsonl: b"{\"e\":1}\n".to_vec(),
                },
                Attachment {
                    name: "empty".into(),
                    meta: b"{\"m\":2}".to_vec(),
                    jsonl: vec![],
                },
            ]
        );
        assert_eq!(tree(&work), ["spill"]);
        assert!(!tmp.path().join("evil.json").exists());
        assert!(store.shutdown(WAIT));

        // Saving refuses a name that isn't ours, and leaves no file.
        let (live, ids) = sample_store(&tmp.path().join("live"));
        for bad in ["..", "../x", "a/b", "A", "", &"a".repeat(65)] {
            let dest = tmp.path().join("bad.aemutraffic");
            let err = save_session_with(&live, &ids, &dest, "1.2.0", &[attachment(bad, &[])])
                .unwrap_err();
            assert!(matches!(err, SessionError::BadTraceName), "{bad}: {err:?}");
            assert!(!dest.exists(), "{bad}");
        }
        // And the same name twice.
        let dest = tmp.path().join("twice.aemutraffic");
        let twice = [attachment("a", &[]), attachment("a", &[])];
        assert!(save_session_with(&live, &ids, &dest, "1.2.0", &twice).is_err());
        assert!(!dest.exists());
    }

    #[test]
    fn duplicate_entry_names_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let m = manifest(3);
        let flows = line(&record(1));
        for twice in ["traces/a.json", FLOWS, "bodies/1-res"] {
            let mut entries = vec![
                e(MANIFEST, m.as_bytes()),
                e(FLOWS, flows.as_bytes()),
                e("bodies/1-res", b"hello"),
                e("traces/a.json", b"{}"),
            ];
            entries.push(e(twice, b"{\"other\":1}"));
            let path = write_file(tmp.path(), "twice.aemutraffic", &raw_zip(&entries));
            let spill = tmp.path().join("s");
            let err = load_session(&path, spill.clone()).unwrap_err();
            assert!(matches!(err, SessionError::Corrupt(_)), "{twice}: {err:?}");
            assert!(!spill.exists(), "{twice}");
        }
    }

    #[test]
    fn the_33rd_attachment_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (live, ids) = sample_store(&tmp.path().join("live"));
        let many: Vec<Attachment> = (0..=MAX_ATTACHMENTS)
            .map(|i| attachment(&format!("t-{i}"), &["{}"]))
            .collect();
        assert_eq!(many.len(), 33);
        let dest = tmp.path().join("many.aemutraffic");
        assert!(matches!(
            save_session_with(&live, &ids, &dest, "1.2.0", &many),
            Err(SessionError::TooLarge(_))
        ));
        assert!(!dest.exists());
        // 32 are fine.
        save_session_with(&live, &ids, &dest, "1.2.0", &many[..MAX_ATTACHMENTS]).unwrap();
        let (store, report) = load(&dest, tmp.path()).unwrap();
        assert_eq!(report.attachments.len(), MAX_ATTACHMENTS);
        assert!(store.shutdown(WAIT));

        // A file with 33 (details or events, by name) is refused.
        let m = manifest(3);
        let flows = line(&record(1));
        let names: Vec<String> = (0..MAX_ATTACHMENTS)
            .map(|i| format!("traces/t-{i}.json"))
            .collect();
        let mut entries = vec![e(MANIFEST, m.as_bytes()), e(FLOWS, flows.as_bytes())];
        entries.extend(names.iter().map(|n| e(n, b"{}")));
        let path = write_file(tmp.path(), "32.aemutraffic", &raw_zip(&entries));
        let (store, report) = load_session(&path, tmp.path().join("s32")).unwrap();
        assert_eq!(report.attachments.len(), MAX_ATTACHMENTS);
        assert!(store.shutdown(WAIT));
        entries.push(e("traces/t-extra.jsonl", b"{}\n"));
        let path = write_file(tmp.path(), "33.aemutraffic", &raw_zip(&entries));
        let err = load_session(&path, tmp.path().join("s33")).unwrap_err();
        assert!(matches!(err, SessionError::TooLarge(_)), "{err:?}");
        assert!(!tmp.path().join("s33").exists(), "no store was made");
    }

    #[test]
    fn attachment_over_16_mib_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (live, ids) = sample_store(&tmp.path().join("live"));
        let dest = tmp.path().join("big.aemutraffic");
        let mut big = attachment("big", &[]);
        big.jsonl = vec![b'\n'; MAX_ATTACHMENT_BYTES + 1];
        assert!(matches!(
            save_session_with(&live, &ids, &dest, "1.2.0", std::slice::from_ref(&big)),
            Err(SessionError::TooLarge(_))
        ));
        assert!(!dest.exists());
        let mut meta = attachment("meta", &[]);
        meta.meta = vec![b' '; MAX_ATTACHMENT_META + 1];
        assert!(matches!(
            save_session_with(&live, &ids, &dest, "1.2.0", &[meta]),
            Err(SessionError::TooLarge(_))
        ));
        assert!(!dest.exists());
        // At the caps it saves and loads.
        big.jsonl.pop();
        let mut meta = attachment("meta", &[]);
        meta.meta = vec![b' '; MAX_ATTACHMENT_META];
        save_session_with(&live, &ids, &dest, "1.2.0", &[big, meta.clone()]).unwrap();
        let (store, report) = load(&dest, tmp.path()).unwrap();
        assert_eq!(report.attachments.len(), 2);
        assert!(report.attachments[0].jsonl.is_empty(), "blank lines only");
        assert_eq!(report.attachments[1], meta);
        assert!(store.shutdown(WAIT));

        // In a file: honest and lying sizes over the caps refuse it.
        let m = manifest(3);
        let flows = line(&record(1));
        let over = vec![b'\n'; MAX_ATTACHMENT_BYTES + 1];
        let long_meta = vec![b' '; MAX_ATTACHMENT_META + 1];
        let cases: Vec<Vec<u8>> = vec![
            raw_zip(&[
                e(MANIFEST, m.as_bytes()),
                e(FLOWS, flows.as_bytes()),
                e("traces/x.json", b"{}"),
                e("traces/x.jsonl", &over),
            ]),
            raw_zip(&[
                e(MANIFEST, m.as_bytes()),
                e(FLOWS, flows.as_bytes()),
                e("traces/x.json", b"{}"),
                Entry {
                    name: "traces/x.jsonl",
                    data: b"{}\n",
                    declared: Some(10 * 1024 * 1024 * 1024),
                },
            ]),
            raw_zip(&[
                e(MANIFEST, m.as_bytes()),
                e(FLOWS, flows.as_bytes()),
                e("traces/x.json", &long_meta),
            ]),
        ];
        for (i, zip) in cases.iter().enumerate() {
            let path = write_file(tmp.path(), &format!("over-{i}.aemutraffic"), zip);
            let spill = tmp.path().join(format!("so-{i}"));
            let err = load_session(&path, spill.clone()).unwrap_err();
            assert!(matches!(err, SessionError::TooLarge(_)), "{i}: {err:?}");
            assert!(!spill.exists(), "{i}");
        }
    }

    #[test]
    fn max_session_file_matches_caps() {
        assert_eq!(MAX_SESSION_FILE, Caps::default().file);
    }
}
