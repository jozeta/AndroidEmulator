//! The Traffic tab's request and response inspector, and what turns
//! recorded flows into text: query parameters, cookies, form fields and body
//! views.
//!
//! Every byte shown came from device or network traffic and is untrusted:
//! headers are read lossily, bodies are read in pages of at most 1 MiB,
//! and everything is made plain (`sanitize_line`) and drawn as plain `egui`
//! text only. HTML is shown as text and never rendered; XML entities are
//! never expanded; images are decoded only on a click, on a worker thread,
//! within limits (see [`super::imagepreview`]). Secret-looking parts of
//! headers and text bodies are highlighted with the Logcat helper, which
//! names the rule only. HTML, XML and JSON bodies and the Raw view get
//! syntax colours from [`super::highlight`] over the plain text (colours
//! only).
//!
//! A flow changed before it went on (by Match & Replace rules or by hand at
//! a breakpoint) shows what was sent, chips that say who changed it (the
//! rules by name; the notes rules leave, such as "Rules took too long", are
//! shown as notes, never as names), what happened at a pause, and per side
//! an Original / Edited toggle for the side's kept original.

use super::h2tab::{H2Action, H2View};
use super::highlight::{Lang, Span, by_line, line_job, spans};
use super::imagepreview::PreviewJob;
use super::lines::fixed_row;
use super::logbuffer::{Hit, hits_of};
use super::logcat::message_job;
use super::marks::{MarkCache, TextMarks, marked_text};
use super::wsview::WsView;
use crate::model::format_bytes;
use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{
    BodyForm, BodyInfo, BodySkip, Command, FlowDetail, FlowId, FlowState, FlowStore, FlowSummary,
    Header, HoldOutcome, Mark, Protocol, ProxyCommand, RULES_TIMED_OUT, Side, StreamRow, Transport,
    connection_streams, grpc_status, hex_rows, is_websocket, peak_concurrency, pretty_json,
    pretty_xml, pseudo_headers, rule_body, sanitize_line, sha256_hex, tls_rejected_label,
};
use egui::{Button, Label, Layout, RichText, ScrollArea, Ui, vec2};
use std::sync::Arc;

/// What the inspector says when its flow went away (cleared, dropped, or a
/// session closed under it).
pub const GONE: &str = "This request is no longer available";
/// A QUIC (UDP) flow's protocol: the proxy never sees inside it.
pub const QUIC_LABEL: &str = "QUIC (not decrypted)";
/// The most query parameters, cookies or form fields listed.
pub const MAX_ITEMS: usize = 500;
/// One page of a body: the first one and every "Load more".
pub const PAGE: u64 = 1024 * 1024;
/// Bytes of a binary body shown as hex.
pub const HEX_PREVIEW: usize = 4096;
/// A line of a body is broken into pieces this long before it is made
/// plain (a minified body is one long line).
const PIECE_CHARS: usize = 2000;
/// Characters of a header value or URL drawn on a row.
const ROW_CHARS: usize = 2000;
/// Bytes of a body the Raw tab shows.
const RAW_BODY: usize = 64 * 1024;

/// The inspector's tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectTab {
    Overview,
    Headers,
    Query,
    Cookies,
    Body,
    Raw,
    /// A WebSocket flow's messages.
    Messages,
    /// An HTTP/2 flow's pseudo-headers, trailers and connection.
    Http2,
}

/// The HTTP/2 tab's built view.
#[derive(Debug)]
struct H2Cache {
    /// The flow, the store `(epoch, version)` and the table's row count.
    key: (Option<FlowId>, (u64, u64), usize),
    built: std::time::Instant,
    view: H2View,
}

/// The HTTP/2 view is rebuilt for the same flow at most this often.
const H2_REBUILD: std::time::Duration = std::time::Duration::from_secs(1);

/// What the HTTP/2 tab can't show (Decision 21).
pub const FRAME_NOTE: &str =
    "Frame details (SETTINGS, flow control, priorities) aren't visible through the proxy.";
/// Streams drawn in the "Same connection" list.
pub(crate) const MAX_STREAM_LINES: usize = 500;
/// Width of a stream's text timing bar (the text copy).
const BAR_CELLS: usize = 24;

impl InspectTab {
    pub const ALL: [InspectTab; 6] = [
        InspectTab::Overview,
        InspectTab::Headers,
        InspectTab::Query,
        InspectTab::Cookies,
        InspectTab::Body,
        InspectTab::Raw,
    ];

    /// The tabs shown for flow `s`: the common ones, plus Messages for a
    /// WebSocket and HTTP/2 for an h2 flow.
    pub fn tabs_for(s: &FlowSummary) -> Vec<InspectTab> {
        let mut tabs = Self::ALL.to_vec();
        if is_websocket(s) {
            tabs.push(InspectTab::Messages);
        }
        if s.protocol == Some(Protocol::Http2) {
            tabs.push(InspectTab::Http2);
        }
        tabs
    }

    pub fn label(self) -> &'static str {
        match self {
            InspectTab::Overview => "Overview",
            InspectTab::Headers => "Headers",
            InspectTab::Query => "Query",
            InspectTab::Cookies => "Cookies",
            InspectTab::Body => "Body",
            InspectTab::Raw => "Raw",
            InspectTab::Messages => "Messages",
            InspectTab::Http2 => "HTTP/2",
        }
    }

    /// Whether the tab shows one side (request or response).
    fn sided(self) -> bool {
        matches!(
            self,
            InspectTab::Headers | InspectTab::Cookies | InspectTab::Body | InspectTab::Raw
        )
    }
}

/// One cookie: from a request's `Cookie` header (no attributes) or a
/// response's `Set-Cookie` (with its attributes, such as `Path=/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub attrs: Vec<String>,
}

/// How a body is shown. Every text is plain already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyView {
    Text(String),
    Json(String),
    Xml(String),
    /// Plain text: HTML is never rendered.
    Html(String),
    /// A PNG or JPEG: shown on a click ("Show image").
    Image,
    Binary {
        mime: String,
        len: u64,
        sha256: String,
        hex: String,
    },
    /// Stored compressed, with no decoded copy.
    Encoded {
        encoding: String,
    },
}

/// How much of a body is shown: the first page, and a page more per "Load
/// more".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyPager {
    pub shown: u64,
    pub total: u64,
}

impl BodyPager {
    pub fn new(total: u64) -> BodyPager {
        BodyPager {
            shown: total.min(PAGE),
            total,
        }
    }

    /// One more page (never past the end).
    pub fn load_more(&mut self) {
        self.shown = self.shown.saturating_add(PAGE).min(self.total);
    }

    pub fn has_more(&self) -> bool {
        self.shown < self.total
    }
}

/// `s` with `%XX` escapes (and `+` as a space when `plus`) decoded; a bad
/// escape stays as written, invalid UTF-8 becomes `�`.
fn percent_decode(s: &str, plus: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%'
            && let Some(hex) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if plus && b == b'+' { b' ' } else { b });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `name=value` pairs split at `sep`, decoded (empty pieces skipped), at
/// most [`MAX_ITEMS`].
fn pairs(text: &str, sep: char, plus: bool) -> Vec<(String, String)> {
    text.split(sep)
        .filter(|p| !p.is_empty())
        .take(MAX_ITEMS)
        .map(|p| {
            let (n, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(n, plus), percent_decode(v, plus))
        })
        .collect()
}

/// The query parameters of a request path, percent-decoded (lossy), at
/// most [`MAX_ITEMS`].
pub fn query_params(path: &str) -> Vec<(String, String)> {
    let without_fragment = path.split('#').next().unwrap_or("");
    match without_fragment.split_once('?') {
        Some((_, query)) => pairs(query, '&', true),
        None => Vec::new(),
    }
}

/// The cookies of one side: a request's `Cookie` headers, or a response's
/// `Set-Cookie` headers; values lossy, at most [`MAX_ITEMS`].
pub fn cookies(headers: &[Header], side: Side) -> Vec<Cookie> {
    let wanted = match side {
        Side::Request => "cookie",
        Side::Response => "set-cookie",
    };
    let mut out = Vec::new();
    for h in headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(wanted))
    {
        let value = String::from_utf8_lossy(&h.value);
        match side {
            Side::Request => {
                for piece in value.split(';').map(str::trim).filter(|p| !p.is_empty()) {
                    if out.len() >= MAX_ITEMS {
                        return out;
                    }
                    let (name, v) = piece.split_once('=').unwrap_or((piece, ""));
                    out.push(Cookie {
                        name: name.trim().to_string(),
                        value: v.trim().to_string(),
                        attrs: vec![],
                    });
                }
            }
            Side::Response => {
                if out.len() >= MAX_ITEMS {
                    return out;
                }
                let mut parts = value.split(';').map(str::trim);
                let first = parts.next().unwrap_or("");
                let (name, v) = first.split_once('=').unwrap_or((first, ""));
                out.push(Cookie {
                    name: name.trim().to_string(),
                    value: v.trim().to_string(),
                    attrs: parts
                        .filter(|p| !p.is_empty())
                        .take(MAX_ITEMS)
                        .map(str::to_string)
                        .collect(),
                });
            }
        }
    }
    out
}

/// The media type of a `Content-Type` value, lower case, without
/// parameters.
fn mime_of(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// The `boundary` parameter of a multipart content type.
fn boundary_of(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let v = v.trim().trim_matches('"');
        (!v.is_empty() && v.len() <= 200).then(|| v.to_string())
    })
}

/// Where `needle` first occurs in `hay` at or after `from`.
fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// A form body's fields: `application/x-www-form-urlencoded` split into
/// decoded names and values; `multipart/form-data` as each part's headers
/// (joined by `; `) and its size, never its contents. `None` for other
/// types. At most [`MAX_ITEMS`].
pub fn form_fields(body: &[u8], content_type: &str) -> Option<Vec<(String, String)>> {
    let mime = mime_of(content_type);
    if mime == "application/x-www-form-urlencoded" {
        return Some(pairs(&String::from_utf8_lossy(body), '&', true));
    }
    if mime != "multipart/form-data" {
        return None;
    }
    let delimiter = format!("--{}", boundary_of(content_type)?);
    let delimiter = delimiter.as_bytes();
    let mut out = Vec::new();
    let mut at = find(body, delimiter, 0)?;
    while out.len() < MAX_ITEMS {
        let start = at + delimiter.len();
        if body.get(start..start + 2) == Some(b"--") {
            break;
        }
        let part_start = if body.get(start..start + 2) == Some(b"\r\n") {
            start + 2
        } else {
            start
        };
        let Some(next) = find(body, delimiter, part_start) else {
            break;
        };
        // The line break before the next delimiter belongs to it.
        let part_end = if next >= 2 && body.get(next - 2..next) == Some(b"\r\n") {
            next - 2
        } else {
            next
        };
        let part = body
            .get(part_start..part_end.max(part_start))
            .unwrap_or(&[]);
        let (head, size) = match find(part, b"\r\n\r\n", 0) {
            Some(i) => (&part[..i], part.len() - i - 4),
            None => (part, 0),
        };
        let head = String::from_utf8_lossy(head)
            .split("\r\n")
            .map(|l| sanitize_line(l, false))
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        out.push((head, format!("{size} bytes")));
        at = next;
    }
    Some(out)
}

/// Whether `bytes` is text: UTF-8 (a character cut at the page's end is
/// fine) without NUL.
pub(super) fn is_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0)
        && match std::str::from_utf8(bytes) {
            Ok(_) => true,
            Err(e) => e.error_len().is_none(),
        }
}

/// Text made plain for drawing, its long lines broken into pieces first.
pub(super) fn plain_body(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (n, line) in text.split('\n').enumerate() {
        if n > 0 {
            out.push('\n');
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        let mut piece = String::new();
        let mut count = 0;
        for c in line.chars() {
            if count == PIECE_CHARS {
                out.push_str(&sanitize_line(&piece, true));
                out.push('\n');
                piece.clear();
                count = 0;
            }
            piece.push(c);
            count += 1;
        }
        out.push_str(&sanitize_line(&piece, true));
    }
    out
}

/// The HTTP/2 tab's lines (all plain): pseudo-headers, trailers and the
/// gRPC status, the other streams on the same connection with a text timing
/// bar and the peak of concurrent streams, and what the proxy can't show.
/// `rows` are the table's flows (the connection's other streams are found
/// in them).
pub fn h2_lines(d: &FlowDetail, rows: &[FlowSummary]) -> Vec<String> {
    let line = |t: &str| sanitize_line(&truncate(t, ROW_CHARS), false);
    let mut out = vec!["Pseudo-headers".to_string()];
    out.extend(
        pseudo_headers(&d.summary, d)
            .iter()
            .map(|(k, v)| line(&format!("{k}: {v}"))),
    );
    out.push(String::new());
    out.push("Trailers".to_string());
    if d.trailers.is_empty() {
        out.push("No trailers".to_string());
    }
    for t in &d.trailers {
        out.push(line(&format!(
            "{}: {}",
            t.name,
            String::from_utf8_lossy(&t.value)
        )));
    }
    if let Some((code, message)) = grpc_status(&d.trailers) {
        let mut text = format!("gRPC status: {code} {}", grpc_code_name(code));
        if !message.is_empty() {
            text.push_str(&format!(" · {message}"));
        }
        out.push(line(text.trim_end()));
    }
    out.push(String::new());
    let streams = connection_streams(rows, &d.summary);
    let cut = if streams.len() >= aemu_core::MAX_STREAMS {
        ", the first 500 only"
    } else {
        ""
    };
    out.push(format!("Same connection ({} streams{cut})", streams.len()));
    out.push(format!(
        "Peak of concurrent streams: {}",
        peak_concurrency(&streams)
    ));
    let first = streams.iter().map(|s| s.start_ms).min().unwrap_or(0);
    let last = streams
        .iter()
        .map(|s| {
            s.start_ms
                .saturating_add(i64::try_from(s.duration_ms.unwrap_or(0)).unwrap_or(0))
        })
        .max()
        .unwrap_or(first);
    let span = u64::try_from(last - first).unwrap_or(0).max(1);
    for s in streams.iter().take(MAX_STREAM_LINES) {
        let mark = if s.id == d.summary.id { "▶" } else { " " };
        out.push(line(&stream_line(mark, s, first, span)));
    }
    out.push(String::new());
    out.push(FRAME_NOTE.to_string());
    out
}

/// One stream of the connection: a mark for the flow shown, its request,
/// status, time and a text bar placed on the connection's time span.
fn stream_line(mark: &str, s: &StreamRow, first: i64, span: u64) -> String {
    let at = u64::try_from(s.start_ms - first).unwrap_or(0);
    let from = usize::try_from(at * BAR_CELLS as u64 / span)
        .unwrap_or(0)
        .min(BAR_CELLS - 1);
    let width = match s.duration_ms {
        Some(d) => usize::try_from(d * BAR_CELLS as u64 / span).unwrap_or(BAR_CELLS),
        None => BAR_CELLS,
    }
    .clamp(1, BAR_CELLS - from);
    let bar: String = (0..BAR_CELLS)
        .map(|i| {
            if (from..from + width).contains(&i) {
                '█'
            } else {
                '·'
            }
        })
        .collect();
    let status = s
        .status
        .map(|c| c.to_string())
        .unwrap_or_else(|| "-".into());
    let time = match s.duration_ms {
        Some(ms) => format!("{ms} ms"),
        None => "open".into(),
    };
    format!(
        "{mark} {} {} · {status} · +{at} ms · {time} {bar}",
        s.method, s.path
    )
}

/// The name of a gRPC status code (the standard ones).
fn grpc_code_name(code: u32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "(not a standard code)",
    }
}

/// A hex dump of the first [`HEX_PREVIEW`] bytes.
fn hex_preview(bytes: &[u8]) -> String {
    let head = &bytes[..bytes.len().min(HEX_PREVIEW)];
    hex_rows(head, 0, HEX_PREVIEW / 16)
        .iter()
        .map(|r| format!("{:08x}  {}  {}", r.offset, r.hex, r.ascii))
        .collect::<Vec<_>>()
        .join("\n")
}

/// How the body `bytes` (a stored page, not compressed) with the given
/// content type is shown.
pub fn body_view(bytes: &[u8], content_type: Option<&str>) -> BodyView {
    let mime = content_type.map(mime_of).unwrap_or_default();
    if matches!(mime.as_str(), "image/png" | "image/jpeg" | "image/jpg") {
        return BodyView::Image;
    }
    if !is_text(bytes) {
        return BodyView::Binary {
            mime: if mime.is_empty() {
                "unknown".to_string()
            } else {
                sanitize_line(&truncate(&mime, 200), false)
            },
            len: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            hex: hex_preview(bytes),
        };
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or(""),
    };
    let json = mime == "application/json" || mime == "text/json" || mime.ends_with("+json");
    let html = mime == "text/html" || mime == "application/xhtml+xml";
    let xml = !html && (mime == "application/xml" || mime == "text/xml" || mime.ends_with("+xml"));
    if html {
        return BodyView::Html(plain_body(text));
    }
    if json && let Some(pretty) = pretty_json(text) {
        return BodyView::Json(plain_body(&pretty));
    }
    if xml && let Some(pretty) = pretty_xml(text) {
        return BodyView::Xml(plain_body(&pretty));
    }
    BodyView::Text(plain_body(text))
}

/// [`body_view`] of a stored body whose `Content-Encoding` is `encoding`:
/// a compressed body (without a decoded copy) is never shown as text.
pub fn body_view_for(bytes: &[u8], content_type: Option<&str>, encoding: Option<&str>) -> BodyView {
    match encoding_of(encoding) {
        Encoding::None => body_view(bytes, content_type),
        Encoding::Decodable(e) | Encoding::NotDecoded(e) => BodyView::Encoded { encoding: e },
    }
}

/// A body's `Content-Encoding`, as far as the inspector cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Encoding {
    None,
    /// gzip or deflate: "Decode" makes a decoded copy.
    Decodable(String),
    /// Anything else (br, zstd, …): shown as binary, not decoded.
    NotDecoded(String),
}

pub fn encoding_of(encoding: Option<&str>) -> Encoding {
    let e = encoding
        .map(|e| sanitize_line(&truncate(e.trim(), 60), false).to_ascii_lowercase())
        .unwrap_or_default();
    match e.as_str() {
        "" | "identity" => Encoding::None,
        "gzip" | "x-gzip" | "deflate" => Encoding::Decodable(e),
        _ => Encoding::NotDecoded(e),
    }
}

/// The line about a body's encoding.
pub fn encoding_note(e: &Encoding) -> Option<String> {
    match e {
        Encoding::None => None,
        Encoding::Decodable(e) => Some(format!("Compressed with {e}")),
        Encoding::NotDecoded(e) => Some(format!("Encoded with {e}; not decoded")),
    }
}

/// Plain lines with their secret hits.
type Lines = Vec<(String, Vec<Hit>)>;

/// The language a body view is coloured as (`None`: plain text).
fn lang_of(view: &BodyView) -> Option<Lang> {
    match view {
        BodyView::Html(_) => Some(Lang::Html),
        BodyView::Xml(_) => Some(Lang::Xml),
        BodyView::Json(_) => Some(Lang::Json),
        _ => None,
    }
}

/// The syntax colours of a body view's text, per line (empty: none).
fn colors_of(view: &BodyView) -> Vec<Vec<Span>> {
    match (view, lang_of(view)) {
        (BodyView::Html(t) | BodyView::Json(t) | BodyView::Xml(t), Some(lang)) => {
            by_line(t, &spans(t, lang))
        }
        _ => Vec::new(),
    }
}

/// The traffic's ranges of the Raw view's first line, which we rebuild:
/// the method and path of a request, the status of a response, never the
/// `version` token (from the flow's protocol, not the wire) nor "(no
/// response)". `pieces` is how many lines the first line became (a long
/// path is cut into pieces; the ones between the first and the last are
/// all path).
fn first_line_limits(
    lines: &Lines,
    pieces: usize,
    side: Side,
    status: Option<u16>,
    version: &str,
) -> Vec<LineLimit> {
    let text = |i: usize| lines.get(i).map_or("", |(t, _)| t.as_str());
    match (side, status) {
        (Side::Response, None) => vec![(0, Vec::new())],
        (Side::Response, Some(_)) => {
            let line = text(0);
            let start = version.len() + 1;
            let status = (line.starts_with(&format!("{version} ")) && start < line.len())
                .then_some(start..line.len());
            vec![(0, status.into_iter().collect())]
        }
        (Side::Request, _) => {
            let last = pieces.saturating_sub(1);
            let tail = format!(" {version}");
            let mut out: Vec<LineLimit> = Vec::new();
            for i in [0, last] {
                if out.iter().any(|(l, _)| *l == i) {
                    continue;
                }
                let line = text(i);
                let mut parts = Vec::new();
                let mut start = 0;
                if i == 0
                    && let Some(space) = line.find(' ')
                {
                    parts.push(0..space);
                    start = space + 1;
                }
                // The version ends the last piece; when it is split across
                // pieces, nothing more of the last piece is marked.
                let end = if i != last {
                    line.len()
                } else if line.ends_with(&tail) {
                    line.len() - tail.len()
                } else {
                    start
                };
                if start < end {
                    parts.push(start..end);
                }
                out.push((i, parts));
            }
            out
        }
    }
}

/// The Raw view's lines (made plain, with their secret hits) and their
/// colours: the head as an HTTP head, an empty line, then the body (if
/// any) coloured as its kind.
fn raw_lines(head: &str, body: Option<(&str, Option<Lang>)>) -> (Lines, Vec<Vec<Span>>) {
    let head = plain_body(head);
    let mut lines = lines_with_hits(&head);
    let mut colors = by_line(&head, &spans(&head, Lang::HttpHead));
    lines.push((String::new(), Vec::new()));
    colors.push(Vec::new());
    if let Some((text, lang)) = body {
        let text = plain_body(text);
        lines.extend(lines_with_hits(&text));
        match lang {
            Some(lang) => colors.extend(by_line(&text, &spans(&text, lang))),
            None => colors.extend(text.split('\n').map(|_| Vec::new())),
        }
    }
    (lines, colors)
}

/// The lines of a body text with their secret hits (worked out once).
fn lines_with_hits(text: &str) -> Vec<(String, Vec<Hit>)> {
    text.split('\n')
        .map(|l| (l.to_string(), hits_of(l)))
        .collect()
}

/// The page of a body held by the inspector.
#[derive(Debug)]
struct LoadedBody {
    side: Side,
    form: BodyForm,
    /// The stored length and decoded copy it was read at: only a change of
    /// these reads it again (a newer row alone doesn't).
    len: u64,
    decoded: Option<(u64, bool)>,
    /// When it was last read: a growing body is read at most every
    /// [`GROW_THROTTLE`].
    read_at: std::time::Instant,
    bytes: Vec<u8>,
    pager: BodyPager,
    view: BodyView,
    /// The view's text as lines with their secret hits.
    lines: Vec<(String, Vec<Hit>)>,
    /// The syntax colours of each line (empty: none).
    colors: Vec<Vec<Span>>,
    /// A request's form fields as lines (worked out once per read).
    fields: Option<Lines>,
}

/// How often a body that grows while it is shown is read again.
const GROW_THROTTLE: std::time::Duration = std::time::Duration::from_millis(500);

/// What the Raw view was built from: the flow, its version, the side and
/// the body page.
type RawKey = (Option<FlowId>, u64, Side, Option<(BodyForm, usize)>);

/// A line that is partly or wholly the app's own words: its number and the
/// ranges of it that came from the traffic (none: never marked).
type LineLimit = (usize, Vec<std::ops::Range<usize>>);

/// The Raw view as built: what from, its lines and colours, and the lines
/// that are partly or wholly the app's own words.
type RawBuilt = (RawKey, Lines, Vec<Vec<Span>>, Vec<LineLimit>);

/// The view a line of highlight marks belongs to, with what its text was
/// made from (a body's form and the bytes read), so a key names its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Pane {
    RequestLine,
    Headers,
    Body(BodyForm, usize),
    Raw(Option<(BodyForm, usize)>),
}

/// A line's highlight marks are kept under its flow, the flow's version,
/// the side, the view and the line's number.
type LineKey = ((Option<FlowId>, u64, Side, Pane), usize);

/// The highlight words for one view's lines: marks matched once per line
/// and kept in the inspector's cache.
struct LineMarks<'a> {
    hl: &'a aemu_core::Highlighter,
    cache: &'a mut MarkCache<LineKey>,
    base: (Option<FlowId>, u64, Side, Pane),
    /// Lines that are partly or wholly the app's own words (a placeholder,
    /// the rebuilt protocol token): marked only inside their ranges.
    ours: &'a [LineLimit],
}

impl LineMarks<'_> {
    /// The marks of line `i`, whose text is `text`.
    fn of(&mut self, i: usize, text: &str) -> Arc<[Mark]> {
        if self.hl.is_empty() {
            return Arc::from([]);
        }
        if let Some((_, parts)) = self.ours.iter().find(|(line, _)| *line == i) {
            // At most a few short lines: matched part by part, uncached.
            let mut marks = Vec::new();
            for r in parts {
                if let Some(part) = text.get(r.clone()) {
                    marks.extend(super::marks::shifted(&self.hl.marks(part), r.start));
                }
            }
            return marks.into();
        }
        self.cache.get_or(self.hl, (self.base, i), text)
    }
}

/// The image preview of the body shown.
#[derive(Default)]
enum Preview {
    #[default]
    None,
    Decoding(PreviewJob),
    Shown(egui::TextureHandle, [usize; 2]),
    Failed(&'static str),
}

impl std::fmt::Debug for Preview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Preview::None => "None",
            Preview::Decoding(_) => "Decoding",
            Preview::Shown(..) => "Shown",
            Preview::Failed(_) => "Failed",
        })
    }
}

/// The inspector of the focused flow: what it shows and what it read (one
/// flow's detail and one body page set), dropped whenever the store changes.
#[derive(Debug)]
pub struct Inspector {
    pub tab: InspectTab,
    pub side: Side,
    flow: Option<FlowId>,
    /// `(store epoch, flow epoch)` the cache belongs to.
    key: (u64, u64),
    seq: u64,
    detail: Option<FlowDetail>,
    body: Option<LoadedBody>,
    /// The flow (or a page of it) went away.
    gone: bool,
    preview: Preview,
    /// The side and form the preview was made for.
    preview_for: Option<(Side, BodyForm)>,
    /// The Raw view's lines and colours, and what they were built from;
    /// last, the lines that are the app's own words.
    raw: Option<RawBuilt>,
    /// A decode was asked for and not answered.
    decoding: Option<Side>,
    /// What the last decode said, if it failed.
    pub decode_error: Option<String>,
    /// Each side (request, response) shows its original, not what was
    /// sent (for the flow shown; only a side that has one).
    original: [bool; 2],
    /// The original of the side shown, ready to draw.
    original_view: Option<OriginalView>,
    /// What changed on the side shown against its original, marked on its
    /// views (made again when the flow, side or body page changes).
    changes: Option<ChangeCache>,
    /// The flow whose hand-edited side was last brought into view: a flow
    /// with one side edited in Intercept opens on it once, then the user's
    /// pick stays.
    edited_side_shown: Option<FlowId>,
    /// The side the user chose, while that flow shows its edited side
    /// instead: it comes back on the next flow and is what is saved.
    chosen: Option<Side>,
    /// The Intercept auto-forward time, for "Auto-forwarded after N min".
    pub auto_forward_secs: u16,
    /// The findings of the flow shown (set by the tab each pass), explained
    /// in the Overview as on the Findings column's hover.
    pub findings: Vec<aemu_core::Finding>,
    /// The technologies seen on the flow shown (set by the tab each pass):
    /// one quiet line under the findings.
    pub technologies: Vec<aemu_core::Finding>,
    /// "Send to Repeater" was clicked for this flow.
    send_to_repeater: Option<FlowId>,
    /// A stream on the HTTP/2 tab was chosen: show that flow.
    select_flow: Option<FlowId>,
    /// Text the HTTP/2 tab's "Copy as text" asked to copy.
    copy_text: Option<String>,
    /// The Messages tab's page and selection.
    ws: WsView,
    /// The HTTP/2 tab's view, with what it was built for and when.
    h2: Option<H2Cache>,
    /// The highlight words in use (set by the tab).
    pub highlighter: Arc<aemu_core::Highlighter>,
    /// The marks of the lines drawn (the request line, headers, body, raw).
    line_marks: MarkCache<LineKey>,
    /// The marks of the Overview's finding texts.
    text_marks: TextMarks,
    /// What was read and built (tests).
    #[cfg(test)]
    pub work: Work,
}

/// What the inspector read and built, counted for tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct Work {
    /// Body reads from the store: `(offset, bytes)`.
    pub reads: Vec<(u64, usize)>,
    pub raw_builds: usize,
    pub form_parses: usize,
    /// Builds of the HTTP/2 tab's lines.
    pub h2_builds: usize,
}

impl Default for Inspector {
    fn default() -> Self {
        Inspector {
            tab: InspectTab::Overview,
            side: Side::Response,
            flow: None,
            key: (0, 0),
            seq: 0,
            detail: None,
            body: None,
            gone: false,
            preview: Preview::None,
            preview_for: None,
            raw: None,
            decoding: None,
            decode_error: None,
            original: [false; 2],
            original_view: None,
            edited_side_shown: None,
            chosen: None,
            changes: None,
            auto_forward_secs: aemu_core::InterceptSettings::default().auto_forward_secs,
            findings: Vec::new(),
            technologies: Vec::new(),
            send_to_repeater: None,
            select_flow: None,
            copy_text: None,
            ws: WsView::default(),
            h2: None,
            highlighter: Arc::new(aemu_core::Highlighter::empty()),
            line_marks: MarkCache::new(),
            text_marks: TextMarks::default(),
            #[cfg(test)]
            work: Work::default(),
        }
    }
}

impl Inspector {
    /// The flow whose "Send to Repeater" was clicked (once).
    pub fn take_send_to_repeater(&mut self) -> Option<FlowId> {
        self.send_to_repeater.take()
    }

    /// The flow a stream row of the HTTP/2 tab asked to show (once).
    pub fn take_select_flow(&mut self) -> Option<FlowId> {
        self.select_flow.take()
    }

    /// The text "Copy as text" asked to copy (once).
    pub fn take_copy_text(&mut self) -> Option<String> {
        self.copy_text.take()
    }

    /// Makes the HTTP/2 view current: built when the flow, the store or the
    /// table's rows changed, another flow at once, the same flow at most once
    /// a second. `true` while a change is waiting for that second.
    fn h2_cached(&mut self, d: &FlowDetail, rows: &[FlowSummary], now: std::time::Instant) -> bool {
        let key = (Some(d.summary.id), self.key, rows.len());
        if let Some(c) = &self.h2 {
            if c.key == key {
                return false;
            }
            if c.key.0 == key.0 && now.saturating_duration_since(c.built) < H2_REBUILD {
                return true;
            }
        }
        #[cfg(test)]
        {
            self.work.h2_builds += 1;
        }
        self.h2 = Some(H2Cache {
            key,
            built: now,
            view: H2View::build(d, rows),
        });
        false
    }

    /// Forgets what was read.
    fn drop_cache(&mut self) {
        self.detail = None;
        self.body = None;
        self.raw = None;
        self.preview = Preview::None;
        self.preview_for = None;
        self.decoding = None;
        self.decode_error = None;
        self.original_view = None;
        self.changes = None;
    }

    /// Whether a detail or body page is held.
    #[cfg(test)]
    pub fn has_cache(&self) -> bool {
        self.detail.is_some() || self.body.is_some()
    }

    /// Whether the flow shown went away.
    #[cfg(test)]
    pub fn is_gone(&self) -> bool {
        self.gone
    }

    /// The body held was read long enough ago for growth to be read (tests).
    #[cfg(test)]
    fn age_body(&mut self) {
        if let Some(b) = self.body.as_mut()
            && let Some(t) = b.read_at.checked_sub(GROW_THROTTLE)
        {
            b.read_at = t;
        }
    }

    /// Sets the preview of the body shown (tests).
    #[cfg(test)]
    fn set_preview(&mut self, preview: Preview) {
        self.preview_for = self.body.as_ref().map(|b| (b.side, b.form));
        self.preview = preview;
    }

    /// Follows the focused flow `focus` of `store` (whose epoch from the
    /// core is `store_epoch`): another store, a cleared one or another flow
    /// drops the cache; a changed row reads the detail again. A flow the
    /// store no longer has shows [`GONE`].
    pub fn sync(&mut self, store: &FlowStore, store_epoch: u64, focus: Option<FlowId>) {
        let key = (store_epoch, store.version().0);
        if focus != self.flow {
            // Another flow starts on what was sent, on the user's side.
            self.original = [false; 2];
            if let Some(side) = self.chosen.take() {
                self.side = side;
            }
        }
        if key.0 != self.key.0 {
            // Another store (a session was opened): its flows are others.
            self.ws.reset();
        }
        if key != self.key || focus != self.flow {
            self.drop_cache();
            self.gone = false;
            self.key = key;
            self.flow = focus;
        }
        let Some(id) = focus else {
            return;
        };
        if self.gone || self.detail.is_some() {
            return;
        }
        match store.detail(id) {
            Some(d) => {
                self.seq = d.summary.seq;
                self.show_edited_side(&d);
                self.detail = Some(d);
            }
            None => self.lose(),
        }
    }

    /// Brings a flow's hand-edited side into view, once per flow: the side
    /// the user changed in Intercept, when only that one was (its
    /// highlights are there). Rule and Remove HSTS edits never move the
    /// side. The move is for this flow only: the user's chosen side comes
    /// back on the next one and is the one saved. A flow picked while still
    /// held switches when the edit arrives; a side the user picks on the
    /// flow wins.
    fn show_edited_side(&mut self, d: &FlowDetail) {
        if self.edited_side_shown == Some(d.summary.id) {
            return;
        }
        let s = &d.summary;
        let side = match (s.req_edit.hand, s.res_edit.hand) {
            (true, false) => Side::Request,
            (false, true) => Side::Response,
            (true, true) => {
                self.edited_side_shown = Some(s.id);
                return;
            }
            (false, false) => return,
        };
        self.edited_side_shown = Some(s.id);
        if side != self.side {
            self.chosen.get_or_insert(self.side);
            self.side = side;
        }
    }

    /// The side the user chose (an edited flow may show the other one for
    /// a while): what the per-device state keeps.
    pub fn chosen_side(&self) -> Side {
        self.chosen.unwrap_or(self.side)
    }

    /// The user picks `side`: it is theirs from now on.
    pub fn pick_side(&mut self, side: Side) {
        self.side = side;
        self.chosen = None;
    }

    /// A highlight jump to flow `id`: opens `tab` and, when given, `side`
    /// as the user's pick, so a hand-edited side doesn't move it.
    pub fn show_part(&mut self, id: FlowId, tab: InspectTab, side: Option<Side>) {
        self.tab = tab;
        if let Some(side) = side {
            self.pick_side(side);
            self.edited_side_shown = Some(id);
        }
    }

    /// The marks for the lines of `pane` on the side shown.
    fn line_marks(&mut self, side: Side, pane: Pane) -> LineMarks<'_> {
        LineMarks {
            hl: &self.highlighter,
            cache: &mut self.line_marks,
            base: (self.flow, self.seq, side, pane),
            ours: &[],
        }
    }

    /// The table's row of the flow shown is at `seq`: a newer row (a
    /// response came, the body grew) is read again at the next sync.
    pub fn row_seq(&mut self, seq: u64) {
        if self.detail.is_some() && seq != self.seq {
            self.detail = None;
        }
    }

    /// The flow went away: drop everything, say so.
    fn lose(&mut self) {
        self.drop_cache();
        self.gone = true;
    }

    /// What changed on the side shown against its original (`None`: the
    /// side wasn't changed, so it has no original). Made again when the
    /// flow, its version, the side or the body read (its form, length,
    /// decoded copy or lines) change; the original view is the one the
    /// Original switch shows.
    fn changes_for(&mut self) -> Option<&ChangeCache> {
        let d = self.detail.as_ref()?;
        let original = original_of(d, self.side)?;
        let body = self.body.as_ref().filter(|b| b.side == self.side);
        let key = (
            self.flow,
            d.summary.seq,
            self.side,
            body.map(|b| (b.form, b.len, b.decoded, b.lines.len())),
        );
        if self.changes.as_ref().is_none_or(|c| c.key != key) {
            let view_key = (self.flow, d.summary.seq, self.side);
            if self
                .original_view
                .as_ref()
                .is_none_or(|o| o.key != view_key)
            {
                self.original_view = OriginalView::of(d, self.side, view_key);
            }
            let view = self.original_view.as_ref()?;
            let now = match self.side {
                Side::Request => &d.req_headers,
                Side::Response => &d.res_headers,
            };
            let headers = changes::header_marks(&view.headers, now);
            let info = match self.side {
                Side::Request => &d.req_body,
                Side::Response => &d.res_body,
            };
            let was = view.body.as_ref().map(|o| BodySide {
                view: &o.view,
                lines: &o.lines,
                len: o.bytes.len() as u64,
            });
            let now = body.map(|b| BodySide {
                view: &b.view,
                lines: &b.lines,
                len: info.len,
            });
            let body = body_changes(original.body_changed, was, now, info);
            self.changes = Some(ChangeCache {
                key,
                headers: Arc::new(headers),
                body: Arc::new(body),
            });
        }
        self.changes.as_ref()
    }

    fn info(&self, side: Side) -> Option<&BodyInfo> {
        let d = self.detail.as_ref()?;
        Some(match side {
            Side::Request => &d.req_body,
            Side::Response => &d.res_body,
        })
    }

    /// The content type of a side (the response's from the summary, the
    /// request's from its headers).
    fn content_type(&self, side: Side) -> Option<String> {
        let d = self.detail.as_ref()?;
        let headers = match side {
            Side::Request => &d.req_headers,
            Side::Response => &d.res_headers,
        };
        headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| String::from_utf8_lossy(&h.value).into_owned())
    }

    /// Reads the first page of the side shown (the decoded copy when there
    /// is one), unless it is held as it is now. A row change that leaves
    /// the body as it was reads nothing; a raw body that grew is read again
    /// at most every [`GROW_THROTTLE`], and then only its new part. Returns
    /// true while growth waits for the throttle (draw again after it).
    pub fn ensure_body(&mut self, store: &FlowStore) -> bool {
        let (Some(id), Some(info)) = (self.flow, self.info(self.side).cloned()) else {
            return false;
        };
        let (form, total) = match info.decoded {
            Some((len, _)) => (BodyForm::Decoded, len),
            None => (BodyForm::Raw, info.len),
        };
        let same = self
            .body
            .as_ref()
            .filter(|b| b.side == self.side && b.form == form);
        if same.is_some_and(|b| b.len == info.len && b.decoded == info.decoded) {
            return false;
        }
        // A raw body that only grew: its new part, not too often.
        if let Some(b) =
            same.filter(|b| form == BodyForm::Raw && b.decoded == info.decoded && info.len > b.len)
        {
            if b.read_at.elapsed() < GROW_THROTTLE {
                return true;
            }
            let pager = BodyPager {
                shown: b.pager.shown.max(total.min(PAGE)).min(total),
                total,
            };
            let offset = b.bytes.len() as u64;
            let want = usize::try_from(pager.shown.saturating_sub(offset)).unwrap_or(usize::MAX);
            let more = if want == 0 {
                Vec::new()
            } else {
                let Some(more) = store.body(id, self.side, form, offset, want) else {
                    self.lose();
                    return false;
                };
                #[cfg(test)]
                self.work.reads.push((offset, more.len()));
                more
            };
            let mut bytes = self.body.take().map(|b| b.bytes).unwrap_or_default();
            bytes.extend_from_slice(&more);
            self.set_body(form, bytes, pager, &info);
            return false;
        }
        let mut pager = BodyPager::new(total);
        if let Some(b) = same {
            pager.shown = b.pager.shown.min(total).max(pager.shown);
        }
        let want = usize::try_from(pager.shown).unwrap_or(usize::MAX);
        let Some(bytes) = store.body(id, self.side, form, 0, want) else {
            self.lose();
            return false;
        };
        #[cfg(test)]
        self.work.reads.push((0, bytes.len()));
        self.set_body(form, bytes, pager, &info);
        false
    }

    fn set_body(&mut self, form: BodyForm, bytes: Vec<u8>, pager: BodyPager, info: &BodyInfo) {
        let ct = self.content_type(self.side);
        let encoding = match form {
            BodyForm::Decoded => None,
            BodyForm::Raw => info.encoding.as_deref(),
        };
        let view = body_view_for(&bytes, ct.as_deref(), encoding);
        let lines = match &view {
            BodyView::Text(t) | BodyView::Json(t) | BodyView::Xml(t) | BodyView::Html(t) => {
                lines_with_hits(t)
            }
            _ => Vec::new(),
        };
        let colors = colors_of(&view);
        let fields = match (self.side, ct.as_deref()) {
            (Side::Request, Some(ct)) => {
                #[cfg(test)]
                {
                    self.work.form_parses += 1;
                }
                form_fields(&bytes, ct)
                    .filter(|f| !f.is_empty())
                    .map(|f| pair_lines(&f, " = "))
            }
            _ => None,
        };
        // A preview is of one side and form only.
        if !matches!(view, BodyView::Image) || self.preview_for != Some((self.side, form)) {
            self.preview = Preview::None;
            self.preview_for = None;
        }
        self.body = Some(LoadedBody {
            side: self.side,
            form,
            len: info.len,
            decoded: info.decoded,
            read_at: std::time::Instant::now(),
            bytes,
            pager,
            view,
            lines,
            colors,
            fields,
        });
    }

    /// "Load more": one more page of the body shown.
    pub fn load_more(&mut self, store: &FlowStore) {
        let (Some(id), Some(b)) = (self.flow, self.body.as_ref()) else {
            return;
        };
        let (side, form, mut pager) = (b.side, b.form, b.pager);
        let offset = b.bytes.len() as u64;
        pager.load_more();
        let want = usize::try_from(pager.shown.saturating_sub(offset)).unwrap_or(usize::MAX);
        let Some(more) = store.body(id, side, form, offset, want) else {
            self.lose();
            return;
        };
        #[cfg(test)]
        self.work.reads.push((offset, more.len()));
        let Some(info) = self.info(side).cloned() else {
            self.lose();
            return;
        };
        let mut bytes = self.body.take().map(|b| b.bytes).unwrap_or_default();
        bytes.extend_from_slice(&more);
        self.set_body(form, bytes, pager, &info);
    }

    /// The core decoded a body: read it again.
    pub fn decoded(&mut self, id: FlowId, side: Side) {
        if self.flow == Some(id) {
            self.decoding = None;
            self.decode_error = None;
            self.detail = None;
            self.body = None;
            self.preview = Preview::None;
            let _ = side;
        }
    }

    /// A decode failed (the core's error, plain).
    pub fn decode_failed(&mut self, text: String) {
        if self.decoding.take().is_some() {
            self.decode_error = Some(text);
        }
    }

    /// Draws the inspector of the focused flow.
    #[allow(clippy::too_many_arguments)]
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        salt: &str,
        store: &Arc<FlowStore>,
        api: u32,
        system_trusted: bool,
        rows: &[FlowSummary],
        out: &mut Vec<Command>,
    ) {
        if let Preview::Decoding(job) = &mut self.preview
            && let Some(result) = job.poll()
        {
            self.preview = match result {
                Ok(image) => {
                    let size = image.resolution();
                    let texture = ui.ctx().load_texture(
                        "traffic-preview",
                        image,
                        egui::TextureOptions::LINEAR,
                    );
                    Preview::Shown(texture, size)
                }
                Err(why) => Preview::Failed(why),
            };
        }
        if self.gone {
            muted(ui, GONE);
            return;
        }
        let Some(d) = self.detail.clone() else {
            return;
        };
        let p = theme::palette_of(ui);
        // The request line heads every tab (method, full URL, version).
        let line = request_line(&d.summary);
        let found = self
            .line_marks(Side::Request, Pane::RequestLine)
            .of(0, &line);
        let hl = Arc::clone(&self.highlighter);
        let size = vec2(ui.available_width(), ui.spacing().interact_size.y);
        ui.allocate_ui_with_layout(size, Layout::right_to_left(egui::Align::Center), |ui| {
            if is_http_request(&d.summary)
                && ui
                    .small_button(SEND_TO_REPEATER)
                    .on_hover_text(
                        "Open this request in a new Repeater tab to edit and send it again",
                    )
                    .clicked()
            {
                self.send_to_repeater = self.flow;
            }
            let text = RichText::new(line.as_str()).monospace().strong();
            match request_change(&d) {
                Some((c, spans)) => marked_label(ui, text, &c, Some(&spans), &p),
                // The URL with the highlight words marked.
                None if !found.is_empty() => {
                    ui.add(Label::new(marked_text(ui, &line, &found, &hl, true)).truncate())
                        .on_hover_text(line.as_str());
                }
                None => {
                    ui.add(Label::new(text).truncate())
                        .on_hover_text(line.as_str());
                }
            }
        });
        edit_facts(ui, &d, self.auto_forward_secs, &p);
        let tabs = InspectTab::tabs_for(&d.summary);
        if !tabs.contains(&self.tab) {
            // The flow shown has no such tab (another kind of flow).
            self.tab = InspectTab::Overview;
        }
        ui.horizontal_wrapped(|ui| {
            for tab in tabs {
                if ui
                    .add(Button::selectable(self.tab == tab, tab.label()))
                    .clicked()
                {
                    self.tab = tab;
                }
            }
            if self.tab.sided() {
                ui.separator();
                for (side, label) in [(Side::Request, "Request"), (Side::Response, "Response")] {
                    if ui
                        .add(Button::selectable(self.side == side, label))
                        .clicked()
                    {
                        self.pick_side(side);
                    }
                }
                if original_of(&d, self.side).is_some() {
                    ui.separator();
                    let shown = &mut self.original[side_index(self.side)];
                    for (to, label, hover) in [
                        (true, ORIGINAL, "As the device or server sent it"),
                        (false, EDITED, "As it went on, after the changes"),
                    ] {
                        if ui
                            .add(Button::selectable(*shown == to, label))
                            .on_hover_text(hover)
                            .clicked()
                        {
                            *shown = to;
                        }
                    }
                }
            }
        });
        ui.add_space(2.0);
        // Read after the side and toggle buttons, so this pass draws what
        // they say.
        let original = self.tab.sided()
            && original_of(&d, self.side).is_some()
            && self.original[side_index(self.side)];
        if original {
            let key = (self.flow, d.summary.seq, self.side);
            if self.original_view.as_ref().is_none_or(|o| o.key != key) {
                self.original_view = OriginalView::of(&d, self.side, key);
            }
            if let Some(o) = &self.original_view {
                let height = ui.available_height().max(40.0);
                super::list_background(ui, height);
                o.ui(ui, salt, self.tab, self.side, height, &p);
                return;
            }
        }
        if matches!(self.tab, InspectTab::Body | InspectTab::Raw) {
            if self.ensure_body(store) {
                ui.ctx().request_repaint_after(GROW_THROTTLE);
            }
            if self.gone {
                muted(ui, GONE);
                return;
            }
        }
        let height = ui.available_height().max(40.0);
        super::list_background(ui, height);
        match self.tab {
            InspectTab::Overview => {
                ScrollArea::vertical()
                    .id_salt(("inspector-overview", salt))
                    .auto_shrink([false, false])
                    .max_height(height)
                    .show(ui, |ui| {
                        overview(
                            ui,
                            &d,
                            api,
                            system_trusted,
                            &p,
                            (&self.findings, &self.technologies),
                            (&self.highlighter, &mut self.text_marks),
                        );
                    });
            }
            InspectTab::Headers => {
                let (headers, side) = match self.side {
                    Side::Request => (&d.req_headers, "request"),
                    Side::Response => (&d.res_headers, "response"),
                };
                let lines: Vec<(String, Vec<Hit>)> = headers.iter().map(header_line).collect();
                let marks = self.changes_for().map(|c| Arc::clone(&c.headers));
                if lines.is_empty() {
                    muted(ui, format!("No {side} headers"));
                    if let Some(n) = marks.as_ref().map(|m| m.removed.len()).filter(|n| *n > 0) {
                        muted(ui, format!("{n} removed by the edit (see Original)"));
                    }
                } else {
                    let words = self.line_marks(self.side, Pane::Headers);
                    text_lines_marked(
                        ui,
                        ("inspector-headers", salt),
                        &lines,
                        &[],
                        marks.as_deref().filter(|m| !m.is_empty()),
                        Some(words),
                        height,
                        &p,
                    );
                }
                if d.headers_truncated {
                    muted(ui, "Some headers weren't kept (too many or too large)");
                }
            }
            InspectTab::Query => {
                let params = query_params(&d.summary.path);
                if params.is_empty() {
                    muted(ui, "No query parameters");
                } else {
                    let lines = pair_lines(&params, " = ");
                    text_lines(ui, ("inspector-query", salt), &lines, &[], height, &p);
                }
            }
            InspectTab::Cookies => {
                let headers = match self.side {
                    Side::Request => &d.req_headers,
                    Side::Response => &d.res_headers,
                };
                let list = cookies(headers, self.side);
                if list.is_empty() {
                    muted(ui, "No cookies");
                } else {
                    let lines: Vec<(String, Vec<Hit>)> = list
                        .iter()
                        .map(|c| {
                            let mut text = format!("{} = {}", c.name, c.value);
                            if !c.attrs.is_empty() {
                                text.push_str(&format!("   ({})", c.attrs.join("; ")));
                            }
                            let line = sanitize_line(&truncate(&text, ROW_CHARS), false);
                            let hits = hits_of(&line);
                            (line, hits)
                        })
                        .collect();
                    text_lines(ui, ("inspector-cookies", salt), &lines, &[], height, &p);
                }
            }
            InspectTab::Body => self.body_tab(ui, salt, store, height, &p, out),
            InspectTab::Raw => self.raw_tab(ui, salt, &d, height, &p),
            InspectTab::Messages => {
                if let Some(id) = self.flow {
                    self.ws.sync(store, id, d.summary.ws_messages);
                    self.ws.ui(ui, salt, height);
                }
            }
            InspectTab::Http2 => {
                let now = std::time::Instant::now();
                if self.h2_cached(&d, rows, now) {
                    ui.ctx().request_repaint_after(H2_REBUILD);
                }
                let Some(c) = &self.h2 else {
                    return;
                };
                let action = ScrollArea::vertical()
                    .id_salt(("inspector-h2", salt))
                    .auto_shrink([false, false])
                    .max_height(height)
                    .show(ui, |ui| super::h2tab::ui(ui, &c.view, &p))
                    .inner;
                match action {
                    Some(H2Action::Copy) => self.copy_text = Some(c.view.text.clone()),
                    Some(H2Action::Select(id)) if Some(id) != self.flow => {
                        self.select_flow = Some(id);
                    }
                    Some(H2Action::Select(_)) | None => {}
                }
            }
        }
    }

    fn body_tab(
        &mut self,
        ui: &mut Ui,
        salt: &str,
        store: &Arc<FlowStore>,
        height: f32,
        p: &theme::Palette,
        out: &mut Vec<Command>,
    ) {
        let Some(info) = self.info(self.side).cloned() else {
            return;
        };
        let Some(id) = self.flow else {
            return;
        };
        if info.len == 0 && info.decoded.is_none() {
            muted(ui, "No body");
            return;
        }
        let Some(b) = self.body.as_ref() else {
            return;
        };
        let total = b.pager.total;
        let shown = b.bytes.len() as u64;
        let form = b.form;
        let view = b.view.clone();
        let more = b.pager.has_more();
        // Facts first: size, cut, decoded.
        let mut facts = format!("{} stored", format_bytes(info.len));
        if info.truncated {
            facts.push_str(" (cut: the rest wasn't kept)");
        }
        if let Some((len, cut)) = info.decoded {
            facts.push_str(&format!(
                " · decoded {}{}",
                format_bytes(len),
                if cut { " (cut)" } else { "" }
            ));
        }
        if more {
            facts.push_str(&format!(
                " · showing {} of {}",
                format_bytes(shown),
                format_bytes(total)
            ));
        }
        let mut load_more = false;
        ui.horizontal_wrapped(|ui| {
            muted(ui, facts);
            if more
                && ui
                    .button("Load more")
                    .on_hover_text("Show the next 1 MiB of the body")
                    .clicked()
            {
                load_more = true;
            }
        });
        if load_more {
            self.load_more(store);
            return;
        }
        // The request's form fields, above its text.
        if self.side == Side::Request
            && let Some(lines) = self.body.as_ref().and_then(|b| b.fields.as_ref())
        {
            ui.label(RichText::new("Form fields").strong());
            let h = (lines.len() as f32 * 20.0).min(height * 0.4);
            text_lines(ui, ("inspector-form", salt), lines, &[], h, p);
            ui.add_space(4.0);
        }
        let body_marks = self.changes_for().map(|c| Arc::clone(&c.body));
        if let Some(c) = body_marks.as_ref().and_then(|m| m.whole.as_ref()) {
            marked_label(ui, RichText::new("Body changed"), c, None, p);
        }
        let rest = ui.available_height().max(40.0);
        match view {
            BodyView::Text(_) | BodyView::Json(_) | BodyView::Xml(_) | BodyView::Html(_) => {
                if matches!(view, BodyView::Html(_)) {
                    muted(ui, "HTML is shown as text; it is never rendered.");
                }
                if let Some(b) = self.body.as_ref() {
                    let words = LineMarks {
                        hl: &self.highlighter,
                        cache: &mut self.line_marks,
                        base: (
                            self.flow,
                            self.seq,
                            b.side,
                            Pane::Body(b.form, b.bytes.len()),
                        ),
                        ours: &[],
                    };
                    text_lines_marked(
                        ui,
                        ("inspector-body", salt),
                        &b.lines,
                        &b.colors,
                        body_marks.as_deref().filter(|m| !m.is_empty()),
                        Some(words),
                        rest,
                        p,
                    );
                }
            }
            BodyView::Encoded { encoding } => {
                let e = encoding_of(Some(&encoding));
                if let Some(note) = encoding_note(&e) {
                    muted(ui, note);
                }
                if let Encoding::Decodable(_) = e {
                    let busy = self.decoding == Some(self.side);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!busy, Button::new("Decode"))
                            .on_hover_text("Keep a decoded copy next to the raw body")
                            .on_disabled_hover_text("Decoding…")
                            .clicked()
                        {
                            self.decoding = Some(self.side);
                            self.decode_error = None;
                            out.push(Command::Proxy(ProxyCommand::DecodeBody {
                                id,
                                side: self.side,
                            }));
                        }
                        if busy {
                            ui.spinner();
                        }
                    });
                }
                if let Some(e) = &self.decode_error {
                    ui.label(RichText::new(e.as_str()).color(p.bad_text));
                }
                if let Some(b) = self.body.as_ref() {
                    binary_facts(
                        ui,
                        salt,
                        &b.bytes,
                        info.sha256.as_deref(),
                        "",
                        total,
                        rest,
                        p,
                    );
                }
            }
            BodyView::Binary { mime, .. } => {
                if let Some(b) = self.body.as_ref() {
                    let whole = (form == BodyForm::Raw)
                        .then_some(info.sha256.as_deref())
                        .flatten();
                    binary_facts(ui, salt, &b.bytes, whole, &mime, total, rest, p);
                }
            }
            BodyView::Image => self.image(ui, salt, store, id, form, total, p),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn image(
        &mut self,
        ui: &mut Ui,
        salt: &str,
        store: &Arc<FlowStore>,
        id: FlowId,
        form: BodyForm,
        total: u64,
        p: &theme::Palette,
    ) {
        let ct = self
            .content_type(self.side)
            .map(|c| sanitize_line(&truncate(&mime_of(&c), 100), false))
            .unwrap_or_default();
        muted(ui, format!("Image · {ct} · {}", format_bytes(total)));
        if self.preview_for != Some((self.side, form)) {
            self.preview = Preview::None;
            self.preview_for = None;
        }
        match &self.preview {
            Preview::None => {
                if ui
                    .button("Show image")
                    .on_hover_text("Decode this image and show it (PNG and JPEG up to 4096 × 4096)")
                    .clicked()
                {
                    let ctx = ui.ctx().clone();
                    self.preview_for = Some((self.side, form));
                    self.preview = Preview::Decoding(PreviewJob::spawn(
                        Arc::clone(store),
                        id,
                        self.side,
                        form,
                        move || ctx.request_repaint(),
                    ));
                }
            }
            Preview::Decoding(_) => {
                ui.spinner();
            }
            Preview::Failed(why) => {
                ui.label(RichText::new(*why).color(p.bad_text));
            }
            Preview::Shown(texture, size) => {
                let (w, h) = (size[0] as f32, size[1] as f32);
                ScrollArea::both()
                    .id_salt(("inspector-image", salt))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let scale = (ui.available_width() / w).min(1.0);
                        ui.image((texture.id(), vec2(w * scale, h * scale)));
                    });
            }
        }
    }

    fn raw_tab(
        &mut self,
        ui: &mut Ui,
        salt: &str,
        d: &FlowDetail,
        height: f32,
        p: &theme::Palette,
    ) {
        let key: RawKey = (
            self.flow,
            d.summary.seq,
            self.side,
            self.body.as_ref().map(|b| (b.form, b.bytes.len())),
        );
        if self.raw.as_ref().is_none_or(|(k, ..)| *k != key) {
            let (lines, colors, ours) = self.build_raw(d);
            self.raw = Some((key, lines, colors, ours));
        }
        if let Some((_, lines, colors, ours)) = &self.raw {
            let words = LineMarks {
                hl: &self.highlighter,
                cache: &mut self.line_marks,
                base: (key.0, key.1, key.2, Pane::Raw(key.3)),
                ours,
            };
            text_lines_marked(
                ui,
                ("inspector-raw", salt),
                lines,
                colors,
                None,
                Some(words),
                height,
                p,
            );
        }
    }

    /// The Raw view of the side shown, built once per [`RawKey`], with the
    /// numbers of the lines that are the app's own words ("(no response)",
    /// the binary body's size, the cut mark), never marked.
    fn build_raw(&mut self, d: &FlowDetail) -> (Lines, Vec<Vec<Span>>, Vec<LineLimit>) {
        #[cfg(test)]
        {
            self.work.raw_builds += 1;
        }
        let s = &d.summary;
        let version = match s.protocol {
            Some(aemu_core::Protocol::Http2) => "HTTP/2",
            _ => "HTTP/1.1",
        };
        let (first, headers) = match self.side {
            Side::Request => (format!("{} {} {version}", s.method, s.path), &d.req_headers),
            Side::Response => (
                match s.status {
                    Some(code) => format!("{version} {code}"),
                    None => format!("{version} (no response)"),
                },
                &d.res_headers,
            ),
        };
        let mut ours: Vec<LineLimit> = Vec::new();
        // The first line as `plain_body` cuts it (a long path makes pieces).
        let first_pieces = plain_body(&first).split('\n').count();
        let mut text = first;
        for h in headers {
            text.push('\n');
            text.push_str(&h.name);
            text.push_str(": ");
            text.push_str(&String::from_utf8_lossy(&h.value));
        }
        // (text, language, whether the whole body is our placeholder,
        // whether its last line is our cut mark)
        let body = self.body.as_ref().map(|b| {
            let head = &b.bytes[..b.bytes.len().min(RAW_BODY)];
            match &b.view {
                BodyView::Binary { .. } | BodyView::Image | BodyView::Encoded { .. } => (
                    format!("[{} of binary body]", format_bytes(b.pager.total)),
                    None,
                    true,
                    false,
                ),
                view => {
                    let mut body = String::from_utf8_lossy(head).into_owned();
                    let cut = (b.bytes.len() as u64) < b.pager.total || b.bytes.len() > RAW_BODY;
                    if cut {
                        body.push_str("\n[…]");
                    }
                    (body, lang_of(view), false, cut)
                }
            }
        });
        let (lines, colors) = raw_lines(&text, body.as_ref().map(|(t, l, ..)| (t.as_str(), *l)));
        ours.extend(first_line_limits(
            &lines,
            first_pieces,
            self.side,
            s.status,
            version,
        ));
        if let Some((_, _, placeholder, cut)) = body {
            // The body starts after the head's lines and the empty line.
            let start = plain_body(&text).split('\n').count() + 1;
            if placeholder {
                ours.push((start, Vec::new()));
            }
            if cut {
                ours.push((lines.len().saturating_sub(1), Vec::new()));
            }
        }
        (lines, colors, ours)
    }
}

/// `name<sep>value` lines (made plain) with their secret hits.
fn pair_lines(pairs: &[(String, String)], sep: &str) -> Vec<(String, Vec<Hit>)> {
    pairs
        .iter()
        .map(|(n, v)| {
            let line = sanitize_line(&truncate(&format!("{n}{sep}{v}"), ROW_CHARS), false);
            let hits = hits_of(&line);
            (line, hits)
        })
        .collect()
}

/// Plain lines in a scrolling list, monospace, the secret-looking parts
/// highlighted (the hover names the rule, never the text). `colors` are
/// the lines' syntax colours, if any (only colours: the text is the same).
fn text_lines(
    ui: &mut Ui,
    salt: (&str, &str),
    lines: &[(String, Vec<Hit>)],
    colors: &[Vec<Span>],
    height: f32,
    p: &theme::Palette,
) {
    text_lines_marked(ui, salt, lines, colors, None, None, height, p);
}

/// [`text_lines`], with the changed text of the lines `marks` names on a
/// red background (only the changed words; an added line whole) and the
/// removed ones as a thin red bar in the gutter; each says what it was and
/// is on hover. The highlight `words` are marked on the lines drawn (each
/// matched once); a secret's look wins over them, and they over syntax
/// colours.
#[allow(clippy::too_many_arguments)]
fn text_lines_marked(
    ui: &mut Ui,
    salt: (&str, &str),
    lines: &[(String, Vec<Hit>)],
    colors: &[Vec<Span>],
    marks: Option<&changes::Marks>,
    mut words: Option<LineMarks<'_>>,
    height: f32,
    p: &theme::Palette,
) {
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let row = ui.fonts_mut(|f| f.row_height(&font));
    let color = ui.visuals().text_color();
    let empty = aemu_core::Highlighter::empty();
    ScrollArea::both()
        .id_salt(salt)
        .max_height(height)
        .auto_shrink([false, true])
        .show_rows(ui, row, lines.len(), |ui, range| {
            let first = range.start;
            let last = lines.len().saturating_sub(1);
            for (n, (text, hits)) in lines[range].iter().enumerate() {
                fixed_row(ui, row, Layout::left_to_right(egui::Align::Center), |ui| {
                    let i = first + n;
                    let bars = marks.map(|m| removed_bars(ui, m, i, i == last, p));
                    let found: Arc<[Mark]> = match words.as_mut() {
                        Some(w) => w.of(i, text),
                        None => Arc::from([]),
                    };
                    let hl = words.as_ref().map_or(&empty, |w| w.hl);
                    let mut job = match colors.get(i) {
                        Some(c) if !c.is_empty() => {
                            line_job(text, c, hits, &found, hl, &font, color, p)
                        }
                        _ if !found.is_empty() => {
                            line_job(text, &[], hits, &found, hl, &font, color, p)
                        }
                        _ => message_job(text, hits, &font, color, p),
                    };
                    if let Some(spans) = marks.and_then(|m| m.spans_of(i, text)) {
                        paint_spans(&mut job, &spans, p);
                    }
                    let response = ui.add(Label::new(job).extend());
                    let secret = (!hits.is_empty()).then(|| {
                        let mut labels: Vec<&str> = hits.iter().map(|h| h.label).collect();
                        labels.dedup();
                        format!("Looks like a secret: {}", labels.join(", "))
                    });
                    // The hover goes on the line itself (the top widget),
                    // so it shows only while the pointer is on it.
                    match (marks.and_then(|m| m.line(i)), secret) {
                        (Some(c), secret) => {
                            response.on_hover_ui(|ui| {
                                change_tip(ui, c);
                                if let Some(secret) = secret {
                                    ui.label(secret);
                                }
                            });
                        }
                        (None, Some(secret)) => {
                            response.on_hover_text(secret);
                        }
                        (None, None) => {}
                    }
                    // Removed lines: the bars, after the line so they are
                    // on top of it.
                    for (k, (bar, c)) in bars.into_iter().flatten().enumerate() {
                        let id = ui.scope_id().with(("removed", i, k));
                        ui.interact(bar, id, egui::Sense::hover())
                            .on_hover_ui(|ui| change_tip(ui, c));
                    }
                });
            }
        });
}

/// Paints the thin red bars, in the gutter of the row `ui` is in, of the
/// lines removed before line `i` (they have no text to colour) and returns
/// their hover areas with their changes. `last`: removed lines after the
/// end go at its bottom.
fn removed_bars<'a>(
    ui: &mut Ui,
    marks: &'a changes::Marks,
    i: usize,
    last: bool,
    p: &theme::Palette,
) -> Vec<(egui::Rect, &'a changes::Change)> {
    let rect = ui.max_rect();
    let mut bars = Vec::new();
    for (at, c) in &marks.removed {
        let y = if *at == i {
            rect.top()
        } else if last && *at > i {
            rect.bottom()
        } else {
            continue;
        };
        let bar = egui::Rect::from_min_max(
            egui::pos2(rect.left(), y - 1.0),
            egui::pos2(rect.left() + 48.0, y + 1.0),
        );
        ui.painter().rect_filled(bar, 0.0, p.bad);
        bars.push((bar.expand2(vec2(0.0, 2.0)), c));
    }
    bars
}

/// The hover of a change: "Original:" and "Now:", each with its own value
/// (plain and capped, in monospace) or a note about it (in italics).
fn change_tip(ui: &mut Ui, c: &changes::Change) {
    ui.set_max_width(520.0);
    for (title, slot, missing) in [
        ("Original:", &c.original, "(not there)"),
        ("Now:", &c.now, "(removed)"),
    ] {
        ui.label(RichText::new(title).strong());
        match slot {
            changes::Slot::Text(v) => {
                ui.add(Label::new(RichText::new(v.as_str()).monospace()).wrap())
            }
            changes::Slot::Note(v) => ui.label(RichText::new(v.as_str()).italics()),
            changes::Slot::Missing => ui.label(RichText::new(missing).italics()),
        };
    }
}

/// A one-line view marked as changed (the request line, a whole body):
/// the changed `spans` of its text (all of it without) on a red
/// background, its change on hover.
fn marked_label(
    ui: &mut Ui,
    text: RichText,
    c: &changes::Change,
    spans: Option<&[std::ops::Range<usize>]>,
    p: &theme::Palette,
) {
    let mut job = egui::text::LayoutJob::default();
    text.append_to(
        &mut job,
        ui.style(),
        egui::FontSelection::Default,
        egui::Align::Center,
    );
    // No spans, or none left (only words removed, or the change is past
    // the cut): the whole line, as header and body lines are.
    let whole = 0..job.text.len();
    let spans = spans
        .filter(|s| !s.is_empty())
        .unwrap_or(std::slice::from_ref(&whole));
    paint_spans(&mut job, spans, p);
    ui.add(Label::new(job).truncate())
        .on_hover_ui(|ui| change_tip(ui, c));
}

/// The background behind changed text: red, light enough in the dark
/// theme and soft enough in the light one for the text on it to read.
pub fn change_bg(p: &theme::Palette) -> egui::Color32 {
    p.bg.lerp_to_gamma(p.bad, 0.42)
}

/// The text colour on [`change_bg`]: the theme's plain text (syntax and
/// secret colours don't read on red).
pub fn change_text(p: &theme::Palette) -> egui::Color32 {
    p.text
}

/// Puts the change background behind the bytes of `job` in `spans`
/// (ranges of its text), cutting its sections where a span starts or ends.
/// Text there takes [`change_text`]; a secret hit there (a part with its
/// own background) keeps its marking as an amber underline.
fn paint_spans(
    job: &mut egui::text::LayoutJob,
    spans: &[std::ops::Range<usize>],
    p: &theme::Palette,
) {
    let (bg, fg) = (change_bg(p), change_text(p));
    if spans.is_empty() {
        return;
    }
    let text = &job.text;
    let mut out = Vec::with_capacity(job.sections.len() + 2 * spans.len());
    for s in &job.sections {
        let r = s.byte_range.start.0..s.byte_range.end.0;
        let mut cuts = vec![r.start, r.end];
        for b in spans.iter().flat_map(|x| [x.start, x.end]) {
            if b > r.start && b < r.end && text.is_char_boundary(b) {
                cuts.push(b);
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        for w in cuts.windows(2) {
            let (from, to) = (w[0], w[1]);
            let mut part = s.clone();
            part.byte_range = egui::text::ByteIndex(from)..egui::text::ByteIndex(to);
            if from > r.start {
                part.leading_space = 0.0;
            }
            if spans.iter().any(|x| x.start <= from && to <= x.end) {
                if part.format.background != egui::Color32::TRANSPARENT {
                    part.format.underline = egui::Stroke::new(2.0, p.warn);
                }
                part.format.background = bg;
                part.format.color = fg;
            }
            out.push(part);
        }
    }
    job.sections = out;
}

/// One body as [`body_changes`] compares it: its view, its lines and its
/// length in bytes.
#[derive(Clone, Copy)]
struct BodySide<'a> {
    view: &'a BodyView,
    lines: &'a [(String, Vec<Hit>)],
    len: u64,
}

impl BodySide<'_> {
    fn is_text(&self) -> bool {
        matches!(
            self.view,
            BodyView::Text(_) | BodyView::Json(_) | BodyView::Xml(_) | BodyView::Html(_)
        )
    }

    /// The body as a hover value: its text, or what it is.
    fn slot(&self) -> changes::Slot {
        match self.view {
            _ if self.len == 0 => changes::Slot::Missing,
            BodyView::Text(t) | BodyView::Json(t) | BodyView::Xml(t) | BodyView::Html(t) => {
                changes::Slot::Text(changes::capped(t))
            }
            _ => changes::Slot::Note(format!("Binary, {} bytes", self.len)),
        }
    }
}

/// The note for a changed body whose original was let go of.
const ORIGINAL_DROPPED: &str = "Original body not kept (dropped to save memory)";

/// A body's changes against its original. Only a body the proxy saw change
/// is marked (`changed`, set where the edit was applied; a head-only edit
/// leaves it unset): line by line when both are text, else the whole body
/// with each value in its slot. A changed body whose original was let go
/// of says so.
fn body_changes(
    changed: bool,
    original: Option<BodySide>,
    now: Option<BodySide>,
    info: &BodyInfo,
) -> changes::Marks {
    if !changed {
        return changes::Marks::default();
    }
    let now_slot = match now {
        Some(n) => n.slot(),
        None if info.len == 0 => changes::Slot::Missing,
        None => changes::Slot::Note(format!("{} bytes", info.len)),
    };
    let whole = |original: changes::Slot| changes::Marks {
        whole: Some(changes::Change {
            original,
            now: now_slot.clone(),
        }),
        ..changes::Marks::default()
    };
    match (original, now) {
        (None, _) => whole(changes::Slot::Note(ORIGINAL_DROPPED.into())),
        (Some(o), Some(n)) if o.is_text() && n.is_text() => {
            let a: Vec<&str> = o.lines.iter().map(|(t, _)| t.as_str()).collect();
            let b: Vec<&str> = n.lines.iter().map(|(t, _)| t.as_str()).collect();
            match changes::text_marks(&a, &b) {
                Some(marks) if marks.is_empty() => whole(o.slot()),
                Some(marks) => marks,
                None => whole(changes::Slot::Note(changes::TOO_DIFFERENT.into())),
            }
        }
        (Some(o), _) => whole(o.slot()),
    }
}

/// What changed on one side of the flow shown, worked out once (shared,
/// so a frame takes it without copying).
#[derive(Debug)]
struct ChangeCache {
    /// The flow, its version, the side and the body read it was made for.
    key: ChangeKey,
    headers: Arc<changes::Marks>,
    body: Arc<changes::Marks>,
}

type ChangeKey = (
    Option<FlowId>,
    u64,
    Side,
    Option<(BodyForm, u64, Option<(u64, bool)>, usize)>,
);

/// A binary body's type, size, SHA-256 and a hex preview.
#[allow(clippy::too_many_arguments)]
fn binary_facts(
    ui: &mut Ui,
    salt: &str,
    bytes: &[u8],
    whole_sha256: Option<&str>,
    mime: &str,
    total: u64,
    height: f32,
    p: &theme::Palette,
) {
    let sha = match whole_sha256 {
        Some(s) => sanitize_line(&truncate(s, 64), false),
        None if (bytes.len() as u64) < total => {
            format!("{} (of the bytes shown)", sha256_hex(bytes))
        }
        None => sha256_hex(bytes),
    };
    if !mime.is_empty() {
        muted(ui, format!("Type: {mime}"));
    }
    muted(ui, format!("Size: {}", format_bytes(total)));
    muted(ui, format!("SHA-256: {sha}"));
    let lines: Vec<(String, Vec<Hit>)> = hex_preview(bytes)
        .split('\n')
        .map(|l| (l.to_string(), Vec::new()))
        .collect();
    text_lines(ui, ("inspector-hex", salt), &lines, &[], height, p);
}

/// What an edit changed against the original, as the inspector marks it.
/// Values are network data: made plain and capped before they are kept.
mod changes {
    use aemu_core::{Diff, DiffOp, Header, line_diff, sanitize_line};
    use std::collections::BTreeMap;
    use std::ops::Range;

    /// Lines longer than this (either side) are marked whole, not word by
    /// word.
    pub const SPAN_CAP: usize = 4096;

    /// At most this many word pairs are compared in one line; more: the
    /// line is marked whole.
    const SPAN_WORK: usize = 250_000;

    /// The words of `text` (runs of letters, digits and `_`, or one other
    /// character each) as byte ranges.
    fn words(text: &str) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut start: Option<usize> = None;
        for (i, c) in text.char_indices() {
            let word = c.is_alphanumeric() || c == '_';
            match (word, start) {
                (true, None) => start = Some(i),
                (true, Some(_)) => {}
                (false, s) => {
                    if let Some(s) = s {
                        out.push(s..i);
                    }
                    start = None;
                    out.push(i..i + c.len_utf8());
                }
            }
        }
        if let Some(s) = start {
            out.push(s..text.len());
        }
        out
    }

    /// The bytes of `now` that differ from `was`, word by word (a longest
    /// common run of words is kept; the words of `now` outside it are
    /// changed), merged where they touch. Empty when only words were
    /// removed. Past [`SPAN_CAP`] or [`SPAN_WORK`]: all of `now`.
    pub fn changed_spans(was: &str, now: &str) -> Vec<Range<usize>> {
        let all: Vec<Range<usize>> = std::iter::once(0..now.len()).collect();
        if was.len() > SPAN_CAP || now.len() > SPAN_CAP {
            return all;
        }
        let (a, b) = (words(was), words(now));
        let word = |t: &str, r: &Range<usize>| t.get(r.clone()).unwrap_or_default().to_string();
        let a: Vec<String> = a.iter().map(|r| word(was, r)).collect();
        let bw: Vec<String> = b.iter().map(|r| word(now, r)).collect();
        // The same words at both ends need no table.
        let pre = a.iter().zip(&bw).take_while(|(x, y)| x == y).count();
        let post = a[pre..]
            .iter()
            .rev()
            .zip(bw[pre..].iter().rev())
            .take_while(|(x, y)| x == y)
            .count();
        let (am, bm) = (&a[pre..a.len() - post], &bw[pre..bw.len() - post]);
        if am.len().saturating_mul(bm.len()) > SPAN_WORK {
            return all;
        }
        // Longest common subsequence of the middle words.
        let (n, m) = (am.len(), bm.len());
        let mut t = vec![0u32; (n + 1) * (m + 1)];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                t[i * (m + 1) + j] = if am[i] == bm[j] {
                    t[(i + 1) * (m + 1) + j + 1] + 1
                } else {
                    t[(i + 1) * (m + 1) + j].max(t[i * (m + 1) + j + 1])
                };
            }
        }
        let mut changed = vec![false; m];
        let (mut i, mut j) = (0, 0);
        while j < m {
            if i < n && am[i] == bm[j] {
                i += 1;
                j += 1;
            } else if i < n && t[(i + 1) * (m + 1) + j] >= t[i * (m + 1) + j + 1] {
                i += 1;
            } else {
                changed[j] = true;
                j += 1;
            }
        }
        let mut out: Vec<Range<usize>> = Vec::new();
        for (k, _) in changed.iter().enumerate().filter(|(_, c)| **c) {
            let r = b[pre + k].clone();
            match out.last_mut() {
                Some(last) if last.end == r.start => last.end = r.end,
                _ => out.push(r),
            }
        }
        out
    }

    /// Bytes of a value a hover shows at most.
    pub const HOVER_CAP: usize = 2048;

    /// The note for texts too different to compare line by line.
    pub const TOO_DIFFERENT: &str = "Too many changes to compare line by line";

    /// Headers the proxy sets or drops itself (hop-by-hop and framing):
    /// left out of the comparison on both sides.
    pub const NOT_COMPARED: [&str; 8] = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "te",
        "upgrade",
        "content-length",
        "trailer",
    ];

    /// One value of a change: the text (plain, capped), a note about it
    /// (the body wasn't kept, is binary, ...), or not there.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Slot {
        Text(String),
        Note(String),
        Missing,
    }

    impl Slot {
        /// The text, when the slot holds one.
        #[cfg(test)]
        pub fn text(&self) -> Option<&str> {
            match self {
                Slot::Text(t) => Some(t),
                _ => None,
            }
        }
    }

    /// One change: the value before (missing: it wasn't there) and now
    /// (missing: removed).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Change {
        pub original: Slot,
        pub now: Slot,
    }

    impl Change {
        pub fn new(original: Option<&str>, now: Option<&str>) -> Change {
            let slot = |v: Option<&str>| v.map_or(Slot::Missing, |v| Slot::Text(capped(v)));
            Change {
                original: slot(original),
                now: slot(now),
            }
        }
    }

    /// The changed lines of a view (by line), the removed ones (before the
    /// line they stood before; the line count: after the end), or one
    /// change for the whole view.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Marks {
        pub lines: BTreeMap<usize, Change>,
        /// The changed bytes of a changed line as shown (a line without:
        /// all of it, as an added one).
        pub spans: BTreeMap<usize, Vec<Range<usize>>>,
        pub removed: Vec<(usize, Change)>,
        pub whole: Option<Change>,
    }

    impl Marks {
        /// The bytes of line `i` (shown as `text`) to mark: its changed
        /// spans, all of it when it was added or the whole view changed,
        /// `None` when it didn't change.
        pub fn spans_of(&self, i: usize, text: &str) -> Option<Vec<Range<usize>>> {
            self.line(i)?;
            let all = || std::iter::once(0..text.len()).collect::<Vec<_>>();
            Some(match self.spans.get(&i) {
                Some(s) => {
                    let s: Vec<Range<usize>> =
                        s.iter().filter(|r| r.end <= text.len()).cloned().collect();
                    if s.is_empty() { all() } else { s }
                }
                None => all(),
            })
        }

        /// Line `i`'s change (the whole view's when it is marked whole).
        pub fn line(&self, i: usize) -> Option<&Change> {
            self.lines.get(&i).or(self.whole.as_ref())
        }

        pub fn is_empty(&self) -> bool {
            self.lines.is_empty() && self.removed.is_empty() && self.whole.is_none()
        }
    }

    /// `text` plain on one line, at most [`HOVER_CAP`] bytes, then
    /// "… (cut)".
    pub fn capped(text: &str) -> String {
        let plain = sanitize_line(text, false);
        if plain.len() <= HOVER_CAP {
            return plain;
        }
        let mut end = HOVER_CAP;
        while !plain.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}… (cut)", &plain[..end])
    }

    /// A header as compared: where it is in its list, its name (as shown
    /// and in lower case) and its value as text.
    struct Compared {
        at: usize,
        shown: String,
        name: String,
        value: String,
    }

    impl Compared {
        fn line(&self) -> String {
            format!("{}: {}", self.shown, self.value)
        }
    }

    /// A side's headers as compared, the same way on both sides: without
    /// [`NOT_COMPARED`], `Cookie` headers joined into one at the first
    /// one's place (as the proxy sends them), values read as text with
    /// invalid bytes replaced (the original head keeps them only that way,
    /// so equal bytes compare equal).
    fn compared(list: &[Header]) -> Vec<Compared> {
        let mut out: Vec<Compared> = Vec::new();
        for (at, h) in list.iter().enumerate() {
            let name = h.name.trim().to_ascii_lowercase();
            if NOT_COMPARED.contains(&name.as_str()) {
                continue;
            }
            let value = String::from_utf8_lossy(&h.value).trim().to_string();
            if name == "cookie"
                && let Some(c) = out.iter_mut().find(|c| c.name == "cookie")
            {
                c.value.push_str("; ");
                c.value.push_str(&value);
                continue;
            }
            out.push(Compared {
                at,
                shown: h.name.clone(),
                name,
                value,
            });
        }
        out
    }

    /// The headers `now` against `original`, compared as [`compared`]
    /// reads them: equal headers pair first, then the rest of a name in
    /// order (a changed value); unpaired ones are added or removed. A
    /// removed header stands before the first header now that came after
    /// it in the original.
    pub fn header_marks(original: &[Header], now: &[Header]) -> Marks {
        let (a, b) = (compared(original), compared(now));
        let mut used = vec![false; a.len()];
        let mut pair: Vec<Option<usize>> = vec![None; b.len()];
        for (i, n) in b.iter().enumerate() {
            let same =
                (0..a.len()).find(|&j| !used[j] && a[j].name == n.name && a[j].value == n.value);
            if let Some(j) = same {
                used[j] = true;
                pair[i] = Some(j);
            }
        }
        let mut marks = Marks::default();
        for (i, n) in b.iter().enumerate() {
            if pair[i].is_some() {
                continue;
            }
            match (0..a.len()).find(|&j| !used[j] && a[j].name == n.name) {
                Some(j) => {
                    used[j] = true;
                    pair[i] = Some(j);
                    marks
                        .lines
                        .insert(n.at, Change::new(Some(&a[j].line()), Some(&n.line())));
                    if let (Some(was), Some(is)) = (original.get(a[j].at), now.get(n.at)) {
                        let spans =
                            changed_spans(&super::header_line(was).0, &super::header_line(is).0);
                        marks.spans.insert(n.at, spans);
                    }
                }
                None => {
                    marks.lines.insert(n.at, Change::new(None, Some(&n.line())));
                }
            }
        }
        for (j, o) in a.iter().enumerate().filter(|(j, _)| !used[*j]) {
            let at = b
                .iter()
                .zip(&pair)
                .filter(|(_, p)| p.is_some_and(|p| p > j))
                .map(|(n, _)| n.at)
                .min()
                .unwrap_or(now.len());
            marks.removed.push((at, Change::new(Some(&o.line()), None)));
        }
        marks.removed.sort_by_key(|(at, _)| *at);
        marks
    }

    /// The text lines `now` against `original` (a line diff): a removed
    /// line followed by an added one is a change, an added line alone an
    /// addition, a removed line alone a bar before the next line. `None`:
    /// too many changes to compare line by line.
    pub fn text_marks(original: &[&str], now: &[&str]) -> Option<Marks> {
        let mut marks = Marks::default();
        if original == now {
            return Some(marks);
        }
        let Diff::Lines(lines) = line_diff(&original.join("\n"), &now.join("\n")) else {
            return None;
        };
        let mut k = 0;
        while k < lines.len() {
            if lines[k].op == DiffOp::Same {
                k += 1;
                continue;
            }
            let start = k;
            while k < lines.len() && lines[k].op != DiffOp::Same {
                k += 1;
            }
            let run = &lines[start..k];
            let removed: Vec<usize> = run.iter().filter_map(|l| l.a).collect();
            let added: Vec<usize> = run.iter().filter_map(|l| l.b).collect();
            // Where a run's removed lines stood in `now`: before the line
            // after the run.
            let next = lines[k..].iter().find_map(|l| l.b).unwrap_or(now.len());
            for (i, &b) in added.iter().enumerate() {
                let was = removed.get(i).and_then(|&a| original.get(a)).copied();
                let is = now.get(b).copied();
                marks.lines.insert(b, Change::new(was, is));
                if let (Some(was), Some(is)) = (was, is) {
                    marks.spans.insert(b, changed_spans(was, is));
                }
            }
            for &a in removed.iter().skip(added.len()) {
                marks.removed.push((
                    added.first().copied().unwrap_or(next),
                    Change::new(original.get(a).copied(), None),
                ));
            }
        }
        Some(marks)
    }
}

/// The Overview tab: the flow's facts as label and value rows.
/// The HTTP version a flow used, as a request line says it (`None` for a
/// QUIC flow, which is never decrypted).
fn http_version(s: &aemu_core::FlowSummary) -> Option<&'static str> {
    if s.transport == Transport::Udp {
        return None;
    }
    Some(match s.protocol {
        Some(aemu_core::Protocol::Http2) => "HTTP/2",
        _ => "HTTP/1.1",
    })
}

/// The inspector's and the row menu's button.
pub const SEND_TO_REPEATER: &str = "Send to Repeater";

/// Whether flow `s` is an HTTP request the Repeater can send again (not a
/// tunnel).
pub fn is_http_request(s: &aemu_core::FlowSummary) -> bool {
    !s.method.eq_ignore_ascii_case("CONNECT") && (s.path.starts_with('/') || s.path == "*")
}

/// The request line's change against the original request (method or
/// target) and its changed bytes in the line shown, `None` when the
/// request kept them.
fn request_change(d: &FlowDetail) -> Option<(changes::Change, Vec<std::ops::Range<usize>>)> {
    let o = d.req_original.as_ref()?;
    let first = o
        .head
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end_matches('\r');
    let mut parts = first.split(' ');
    let (method, target) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let s = &d.summary;
    let origin = format!("{}://{}", s.scheme, s.host);
    let target = target.strip_prefix(origin.as_str()).unwrap_or(target);
    if method == s.method && target == s.path {
        return None;
    }
    let mut was = s.clone();
    was.method = method.to_string();
    was.path = target.to_string();
    let spans = changes::changed_spans(&request_line(&was), &request_line(s));
    Some((
        changes::Change::new(
            Some(&format!("{method} {target}")),
            Some(&format!("{} {}", s.method, s.path)),
        ),
        spans,
    ))
}

/// The request line: method, full URL and HTTP version (plain, cut).
pub fn request_line(s: &aemu_core::FlowSummary) -> String {
    let version = http_version(s).unwrap_or(QUIC_LABEL);
    sanitize_line(
        &truncate(&format!("{} {} {version}", s.method, s.url()), ROW_CHARS),
        false,
    )
}

/// Headers as plain lines, secret-looking parts highlighted (labels only).
fn header_rows(ui: &mut Ui, title: &str, headers: &[Header], p: &theme::Palette) {
    ui.add_space(6.0);
    ui.label(RichText::new(title).strong());
    if headers.is_empty() {
        muted(ui, "None");
        return;
    }
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let color = ui.visuals().text_color();
    for h in headers {
        let line = sanitize_line(
            &truncate(
                &format!("{}: {}", h.name, String::from_utf8_lossy(&h.value)),
                ROW_CHARS,
            ),
            false,
        );
        let hits = hits_of(&line);
        let job = message_job(&line, &hits, &font, color, p);
        let response = ui.add(Label::new(job).wrap());
        if !hits.is_empty() {
            let mut labels: Vec<&str> = hits.iter().map(|h| h.label).collect();
            labels.dedup();
            response.on_hover_text(format!("Looks like a secret: {}", labels.join(", ")));
        }
    }
}

/// Technology names shown at most on the Overview's line.
const TECH_NAMES: usize = 8;

/// The Overview's quiet line of a flow's technologies: "Technologies:" and
/// the names, comma-separated, each once, plain, at most [`TECH_NAMES`]
/// (then "… N more"); `None` without any.
fn technologies_line(technologies: &[aemu_core::Finding]) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    for t in technologies {
        let name = sanitize_line(&truncate(t.rule, 40), false);
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    if names.is_empty() {
        return None;
    }
    let more = names.len().saturating_sub(TECH_NAMES);
    names.truncate(TECH_NAMES);
    let mut line = format!("Technologies: {}", names.join(", "));
    if more > 0 {
        line.push_str(&format!(" … {more} more"));
    }
    Some(line)
}

/// The Overview's App row: inferred (a best guess) unless the app's
/// redirect sent the connection, which names it for certain (M7 D21.8).
pub fn app_row(s: &aemu_core::FlowSummary) -> (&'static str, String) {
    let name = sanitize_line(&truncate(s.package_label(), ROW_CHARS), false);
    if s.app_source == aemu_core::AppSource::Redirect {
        ("App", name)
    } else {
        ("App (inferred)", format!("{name} (inferred)"))
    }
}

fn overview(
    ui: &mut Ui,
    d: &FlowDetail,
    api: u32,
    system_trusted: bool,
    p: &theme::Palette,
    (findings, technologies): (&[aemu_core::Finding], &[aemu_core::Finding]),
    marks: (&aemu_core::Highlighter, &mut TextMarks),
) {
    let s = &d.summary;
    let plain = |t: &str| sanitize_line(&truncate(t, ROW_CHARS), false);
    let protocol = if s.transport == Transport::Udp {
        QUIC_LABEL.to_string()
    } else {
        s.protocol
            .map(|p| p.label().to_string())
            .unwrap_or_default()
    };
    let status = match (&s.state, s.status) {
        (FlowState::TlsRejected, _) => tls_rejected_label(api, system_trusted).to_string(),
        (FlowState::Error(e), _) => format!("Error: {}", plain(e)),
        (_, Some(code)) => code.to_string(),
        (FlowState::Pending, None) => "Waiting for the response…".to_string(),
        (FlowState::Complete, None) => String::new(),
    };
    let mut rows: Vec<(&str, String)> = vec![("Status", status)];
    if let Some(changed) = changed_text(s) {
        rows.push(("Changed", changed));
    }
    rows.extend([
        ("Protocol", protocol),
        ("Device", plain(&s.device)),
        app_row(s),
        (
            "Content type",
            s.content_type.as_deref().map(plain).unwrap_or_default(),
        ),
        ("Request body", format_bytes(s.req_size)),
        ("Response body", format_bytes(s.res_size)),
        (
            "Duration",
            s.duration_ms
                .map(|ms| format!("{ms} ms"))
                .unwrap_or_default(),
        ),
    ]);
    egui::Grid::new("inspector-overview-grid")
        .num_columns(2)
        .striped(false)
        .show(ui, |ui| {
            for (label, value) in rows {
                ui.label(RichText::new(label).color(p.muted));
                ui.add(Label::new(value).wrap());
                ui.end_row();
            }
        });
    if !findings.is_empty() {
        // The same explanations as the Findings column's hover.
        ui.add_space(6.0);
        ui.label(RichText::new("Findings").strong());
        let (shown, more) = super::finding_explain::explain(findings);
        super::finding_explain::show_explained(ui, &shown, more, marks);
    }
    if let Some(line) = technologies_line(technologies) {
        ui.add(Label::new(RichText::new(line).color(p.muted)).wrap());
    }
    header_rows(ui, "Request headers", &d.req_headers, p);
    header_rows(ui, "Response headers", &d.res_headers, p);
    if d.headers_truncated {
        muted(ui, "Some headers weren't kept (too many or too large)");
    }
}

/// The side toggle's labels.
pub const ORIGINAL: &str = "Original";
pub const EDITED: &str = "Edited";
/// An original kept without its body.
pub const ORIGINAL_BODY_SAME: &str =
    "The body wasn't kept separately: it went on as it came (see Edited)";

/// Whether an entry of `rules_applied` is a note the proxy left (rules
/// timed out, body rules skipped), not a rule's name.
pub fn is_rule_note(entry: &str) -> bool {
    entry == RULES_TIMED_OUT || BodySkip::ALL.iter().any(|k| k.note() == entry)
}

/// The entries of `rules_applied` that are `note` (or not), plain, each
/// once, in order.
fn applied(d: &FlowDetail, note: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in &d.rules_applied {
        if is_rule_note(entry) != note {
            continue;
        }
        let text = sanitize_line(&truncate(entry, aemu_core::MAX_RULE_NAME), false);
        if !out.contains(&text) {
            out.push(text);
        }
    }
    out
}

/// The chips over an edited flow: "Edited by rules: <names>" and "Edited
/// by you".
pub fn edit_chips(d: &FlowDetail) -> Vec<String> {
    let s = &d.summary;
    let mut chips = Vec::new();
    if s.req_edit.rules || s.res_edit.rules {
        let names = applied(d, false);
        chips.push(if names.is_empty() {
            "Edited by rules".to_string()
        } else {
            format!("Edited by rules: {}", names.join(", "))
        });
    }
    if s.req_edit.hand || s.res_edit.hand {
        chips.push("Edited by you".to_string());
    }
    chips
}

/// Who changed a flow and which sides, for the Overview's "Changed" row:
/// "By you in Intercept (request, response)", "By rules or Remove HSTS
/// (response)" (Remove HSTS works as a rule), both joined by "; "; `None`
/// when nothing changed it.
pub fn changed_text(s: &FlowSummary) -> Option<String> {
    let sides = |req: bool, res: bool| match (req, res) {
        (true, true) => "request, response",
        (true, false) => "request",
        _ => "response",
    };
    let mut parts = Vec::new();
    if s.req_edit.hand || s.res_edit.hand {
        parts.push(format!(
            "By you in Intercept ({})",
            sides(s.req_edit.hand, s.res_edit.hand)
        ));
    }
    if s.req_edit.rules || s.res_edit.rules {
        parts.push(format!(
            "By rules or Remove HSTS ({})",
            sides(s.req_edit.rules, s.res_edit.rules)
        ));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// The notes Match & Replace left on a flow (it went on unchanged, or its
/// body was left alone, and why).
pub fn rule_notes(d: &FlowDetail) -> Vec<String> {
    applied(d, true)
}

/// Minutes as the hold line says them.
fn minutes(secs: u16) -> String {
    if secs.is_multiple_of(60) {
        format!("{} min", secs / 60)
    } else {
        format!("{:.1} min", f32::from(secs) / 60.0)
    }
}

/// What happened to each side held at a breakpoint (the auto-forward time
/// is the current setting's).
pub fn hold_lines(d: &FlowDetail, auto_forward_secs: u16) -> Vec<String> {
    [("Request", d.req_hold), ("Response", d.res_hold)]
        .into_iter()
        .filter_map(|(side, outcome)| {
            Some(match outcome? {
                HoldOutcome::Forwarded => format!("{side} paused, then forwarded unchanged"),
                HoldOutcome::Edited => format!("{side} paused, then forwarded with your edits"),
                HoldOutcome::Dropped => format!("{side} paused, then dropped"),
                HoldOutcome::AutoForwarded => {
                    format!("{side} auto-forwarded after {}", minutes(auto_forward_secs))
                }
                HoldOutcome::Released => {
                    format!("{side} released unchanged when Intercept went off")
                }
            })
        })
        .collect()
}

/// The chips, rule notes and hold lines of a flow, under its request line.
fn edit_facts(ui: &mut Ui, d: &FlowDetail, auto_forward_secs: u16, p: &theme::Palette) {
    let chips = edit_chips(d);
    if !chips.is_empty() {
        ui.horizontal_wrapped(|ui| {
            for chip in chips {
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(egui::Stroke::new(1.0, p.border))
                    .corner_radius(4.0)
                    .inner_margin(egui::Margin::symmetric(6, 1))
                    .show(ui, |ui| {
                        ui.label(RichText::new(chip).color(p.warn_text));
                    });
            }
        });
    }
    for line in rule_notes(d)
        .into_iter()
        .chain(hold_lines(d, auto_forward_secs))
    {
        muted(ui, line);
    }
}

fn side_index(side: Side) -> usize {
    match side {
        Side::Request => 0,
        Side::Response => 1,
    }
}

fn original_of(d: &FlowDetail, side: Side) -> Option<&aemu_core::Original> {
    match side {
        Side::Request => d.req_original.as_ref(),
        Side::Response => d.res_original.as_ref(),
    }
}

/// A header line as the Headers tab shows it (plain, cut, its secret hits).
fn header_line(h: &Header) -> (String, Vec<Hit>) {
    let line = sanitize_line(
        &truncate(
            &format!("{}: {}", h.name, String::from_utf8_lossy(&h.value)),
            ROW_CHARS,
        ),
        false,
    );
    let hits = hits_of(&line);
    (line, hits)
}

fn header_value(headers: &[Header], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned())
}

/// The original body, ready to draw.
struct OriginalBody {
    view: BodyView,
    lines: Lines,
    colors: Vec<Vec<Span>>,
    /// The bytes the view was made from (decoded when gzip or deflate).
    bytes: Vec<u8>,
}

/// One side's original (as the device or server sent it), built once.
struct OriginalView {
    key: (Option<FlowId>, u64, Side),
    headers: Vec<Header>,
    head_lines: Lines,
    /// `None`: the body wasn't kept (it went on as it came).
    body: Option<OriginalBody>,
    raw: (Lines, Vec<Vec<Span>>),
}

/// Sizes only: the original is network data.
impl std::fmt::Debug for OriginalView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginalView")
            .field("headers", &self.headers.len())
            .field("body", &self.body.as_ref().map(|b| b.bytes.len()))
            .finish_non_exhaustive()
    }
}

impl OriginalView {
    fn of(d: &FlowDetail, side: Side, key: (Option<FlowId>, u64, Side)) -> Option<OriginalView> {
        let o = original_of(d, side)?;
        let mut lines = o
            .head
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .filter(|l| !l.is_empty());
        let first = lines.next().unwrap_or_default().to_string();
        let headers: Vec<Header> = lines
            .filter_map(|l| {
                let (name, value) = l.split_once(':')?;
                Some(Header {
                    name: name.trim().to_string(),
                    value: value.trim().as_bytes().to_vec(),
                })
            })
            .collect();
        let head_lines: Lines = headers.iter().map(header_line).collect();
        let ct = header_value(&headers, "content-type");
        let encoding = header_value(&headers, "content-encoding");
        let body = o.body.as_ref().map(|raw| {
            let raw = &raw[..raw.len().min(PAGE as usize)];
            let (bytes, view) = match rule_body(encoding.as_deref(), raw) {
                Some(decoded) => {
                    let view = body_view_for(&decoded, ct.as_deref(), None);
                    (decoded, view)
                }
                None => (
                    raw.to_vec(),
                    body_view_for(raw, ct.as_deref(), encoding.as_deref()),
                ),
            };
            let lines = match &view {
                BodyView::Text(t) | BodyView::Json(t) | BodyView::Xml(t) | BodyView::Html(t) => {
                    lines_with_hits(t)
                }
                _ => Vec::new(),
            };
            let colors = colors_of(&view);
            OriginalBody {
                view,
                lines,
                colors,
                bytes,
            }
        });
        let mut text = first;
        for h in &headers {
            text.push('\n');
            text.push_str(&h.name);
            text.push_str(": ");
            text.push_str(&String::from_utf8_lossy(&h.value));
        }
        let raw_body = body.as_ref().map(|b| match &b.view {
            BodyView::Binary { .. } | BodyView::Image | BodyView::Encoded { .. } => (
                format!("[{} of binary body]", format_bytes(b.bytes.len() as u64)),
                None,
            ),
            view => {
                let cut = &b.bytes[..b.bytes.len().min(RAW_BODY)];
                let mut t = String::from_utf8_lossy(cut).into_owned();
                if b.bytes.len() > RAW_BODY {
                    t.push_str("\n[…]");
                }
                (t, lang_of(view))
            }
        });
        let raw = raw_lines(&text, raw_body.as_ref().map(|(t, l)| (t.as_str(), *l)));
        Some(OriginalView {
            key,
            headers,
            head_lines,
            body,
            raw,
        })
    }

    /// Draws tab `tab` of the original.
    fn ui(
        &self,
        ui: &mut Ui,
        salt: &str,
        tab: InspectTab,
        side: Side,
        height: f32,
        p: &theme::Palette,
    ) {
        match tab {
            InspectTab::Headers => {
                if self.head_lines.is_empty() {
                    muted(ui, "No headers");
                } else {
                    text_lines(
                        ui,
                        ("inspector-orig-headers", salt),
                        &self.head_lines,
                        &[],
                        height,
                        p,
                    );
                }
            }
            InspectTab::Cookies => {
                let lines: Lines = cookies(&self.headers, side)
                    .iter()
                    .map(|c| {
                        let mut text = format!("{} = {}", c.name, c.value);
                        if !c.attrs.is_empty() {
                            text.push_str(&format!("   ({})", c.attrs.join("; ")));
                        }
                        let line = sanitize_line(&truncate(&text, ROW_CHARS), false);
                        let hits = hits_of(&line);
                        (line, hits)
                    })
                    .collect();
                if lines.is_empty() {
                    muted(ui, "No cookies");
                } else {
                    text_lines(ui, ("inspector-orig-cookies", salt), &lines, &[], height, p);
                }
            }
            InspectTab::Body => match &self.body {
                None => muted(ui, ORIGINAL_BODY_SAME),
                Some(b) if b.bytes.is_empty() => muted(ui, "No body"),
                Some(b) => match &b.view {
                    BodyView::Text(_)
                    | BodyView::Json(_)
                    | BodyView::Xml(_)
                    | BodyView::Html(_) => {
                        text_lines(
                            ui,
                            ("inspector-orig-body", salt),
                            &b.lines,
                            &b.colors,
                            height,
                            p,
                        );
                    }
                    BodyView::Binary { mime, .. } => {
                        binary_facts(
                            ui,
                            salt,
                            &b.bytes,
                            None,
                            mime,
                            b.bytes.len() as u64,
                            height,
                            p,
                        );
                    }
                    BodyView::Image | BodyView::Encoded { .. } => {
                        binary_facts(
                            ui,
                            salt,
                            &b.bytes,
                            None,
                            "",
                            b.bytes.len() as u64,
                            height,
                            p,
                        );
                    }
                },
            },
            InspectTab::Raw => {
                text_lines(
                    ui,
                    ("inspector-orig-raw", salt),
                    &self.raw.0,
                    &self.raw.1,
                    height,
                    p,
                );
            }
            InspectTab::Overview | InspectTab::Query | InspectTab::Messages | InspectTab::Http2 => {
            }
        }
    }
}

/// The credentials dialog's line when the rules found credentials.
pub const CRED_FOUND: &str = "This contains credentials (tokens, cookies, passwords or keys).";
/// ...and when some bodies couldn't be checked.
pub const CRED_UNCHECKED: &str = "Some bodies couldn't be checked for credentials (compressed or binary); without credentials they are left out.";

/// The user's answer in the credentials dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredChoice {
    WithoutCredentials,
    Include,
    Cancel,
}

/// What the credentials dialog asks about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredAction {
    /// Copy as cURL: both commands are made already.
    Curl { keep: String, redacted: String },
    /// Export HAR…: the flows, checked in the store at `epoch`.
    Har { ids: Vec<FlowId>, epoch: u64 },
}

/// The credentials dialog: which case happened, and for what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredDialog {
    pub found: bool,
    pub unchecked: bool,
    pub action: CredAction,
}

impl CredDialog {
    /// The button that leaves the credentials out.
    pub fn without_label(&self) -> &'static str {
        match self.action {
            CredAction::Curl { .. } => "Copy without credentials",
            CredAction::Har { .. } => "Export without credentials",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::traffic::TrafficView;
    use crate::panels::{DeviceKind, table};
    use crate::pickers::{self, Pick};
    use aemu_core::{
        Command, Event, FlowState, FlowStore, HarCredentials, NewFlow, OffsetDateTime, Protocol,
        ProxyCommand, StoreLimits, Transport,
    };
    use egui::Modifiers;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn h(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    #[test]
    fn json_body_is_reindented_and_invalid_json_falls_back_to_text() {
        let v = body_view(
            br#"{"a":[1,2],"b":"x"}"#,
            Some("application/json; charset=utf-8"),
        );
        let BodyView::Json(text) = v else {
            panic!("{v:?}");
        };
        assert!(text.contains("\n  \"a\": ["), "{text}");
        // A +json type counts too.
        assert!(matches!(
            body_view(b"[1]", Some("application/problem+json")),
            BodyView::Json(_)
        ));
        // Not JSON after all: plain text, as it is.
        assert_eq!(
            body_view(br#"{"a":"#, Some("application/json")),
            BodyView::Text(r#"{"a":"#.into())
        );
        // Control characters are made visible.
        let BodyView::Text(t) = body_view(b"{\x1b[31m", Some("application/json")) else {
            panic!();
        };
        assert!(!t.contains('\u{1b}'), "{t:?}");
    }

    #[test]
    fn xml_body_is_pretty_printed_without_entities() {
        let xml = br#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e "EXPANDED">]><r><a>&e;</a></r>"#;
        let v = body_view(xml, Some("application/xml"));
        let BodyView::Xml(text) = v else {
            panic!("{v:?}");
        };
        assert!(!text.contains("EXPANDED"), "{text}");
        assert!(!text.contains("DOCTYPE"), "{text}");
        assert!(text.contains("&e;"), "kept as written: {text}");
        assert!(text.contains("\n  <a>"), "{text}");
        assert!(matches!(
            body_view(b"<a>", Some("text/xml")),
            BodyView::Text(_)
        ));
    }

    #[test]
    fn html_is_shown_as_plain_text() {
        let html = b"<html><body><script>alert(1)</script><b>hi</b>\x07</body></html>";
        let v = body_view(html, Some("text/html; charset=utf-8"));
        let BodyView::Html(text) = v else {
            panic!("{v:?}");
        };
        assert!(
            text.starts_with("<html><body><script>alert(1)</script>"),
            "{text}"
        );
        assert!(!text.contains('\u{7}'), "made plain");
    }

    #[test]
    fn body_views_get_colours_by_kind() {
        use super::super::highlight::Role;
        let roles = |v: &BodyView| -> Vec<Role> {
            colors_of(v)
                .iter()
                .flatten()
                .map(|(_, r)| *r)
                .filter(|r| *r != Role::Plain)
                .collect()
        };
        let html = body_view(b"<p class=\"a\">x</p>", Some("text/html"));
        assert!(roles(&html).contains(&Role::Tag));
        assert!(roles(&html).contains(&Role::AttrName));
        let json = body_view(b"{\"k\": 1}", Some("application/json"));
        assert!(roles(&json).contains(&Role::Key));
        assert!(roles(&json).contains(&Role::Number));
        let xml = body_view(b"<a b=\"c\"/>", Some("application/xml"));
        assert!(roles(&xml).contains(&Role::AttrValue));
        let text = body_view(b"<p>not html</p>", Some("text/plain"));
        assert!(colors_of(&text).is_empty(), "plain text stays plain");
        // One entry per line of the view.
        let BodyView::Json(t) = &json else {
            panic!("{json:?}");
        };
        assert_eq!(colors_of(&json).len(), t.split('\n').count());
    }

    #[test]
    fn raw_lines_colour_the_head_and_the_body_by_kind() {
        use super::super::highlight::Role;
        let head = "HTTP/1.1 200\nContent-Type: text/html";
        let (lines, colors) = raw_lines(head, Some(("<b>hi</b>\n[…]", Some(Lang::Html))));
        let text: Vec<&str> = lines.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(
            text,
            [
                "HTTP/1.1 200",
                "Content-Type: text/html",
                "",
                "<b>hi</b>",
                "[…]"
            ]
        );
        assert_eq!(colors.len(), lines.len());
        assert_eq!(colors[0], [(0..12, Role::StartLine)]);
        assert_eq!(colors[1][0], (0..12, Role::HeaderName));
        assert!(colors[3].iter().any(|(_, r)| *r == Role::Tag));
        // No body: the head and an empty line; a binary body is plain.
        let (lines, _) = raw_lines(head, None);
        assert_eq!(lines.len(), 3);
        let (_, colors) = raw_lines(head, Some(("[1 KB of binary body]", None)));
        assert!(colors[3].iter().all(|(_, r)| *r == Role::Plain));
        // Control characters are made plain first.
        let (lines, _) = raw_lines("GET / HTTP/1.1\nX: a\u{1b}[31m", None);
        assert!(!lines[1].0.contains('\u{1b}'));
    }

    #[test]
    fn binary_shows_type_size_hash_and_hex() {
        let bytes: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();
        let v = body_view(&bytes, Some("application/octet-stream"));
        let BodyView::Binary {
            mime,
            len,
            sha256,
            hex,
        } = v
        else {
            panic!("{v:?}");
        };
        assert_eq!(mime, "application/octet-stream");
        assert_eq!(len, 10_000);
        assert_eq!(sha256, aemu_core::sha256_hex(&bytes));
        assert!(hex.starts_with("00000000  00 01 02 03"), "{hex}");
        // 4 KiB of hex: 256 rows of 16 bytes.
        assert_eq!(hex.lines().count(), 256);
        // Without a type, and an image we don't decode, still binary facts.
        assert!(
            matches!(body_view(&[0, 1, 2], None), BodyView::Binary { mime, .. } if mime == "unknown")
        );
        assert!(matches!(
            body_view(b"GIF89a\0", Some("image/gif")),
            BodyView::Binary { .. }
        ));
        assert_eq!(body_view(b"\x89PNG", Some("image/png")), BodyView::Image);
        assert_eq!(body_view(b"\xff\xd8", Some("image/jpeg")), BodyView::Image);
    }

    #[test]
    fn gzip_body_offers_decode_and_br_says_not_decoded() {
        assert_eq!(
            encoding_of(Some("gzip")),
            Encoding::Decodable("gzip".into())
        );
        assert_eq!(
            encoding_of(Some(" Deflate ")),
            Encoding::Decodable("deflate".into())
        );
        assert_eq!(encoding_of(Some("br")), Encoding::NotDecoded("br".into()));
        assert_eq!(encoding_of(Some("identity")), Encoding::None);
        assert_eq!(encoding_of(None), Encoding::None);
        assert_eq!(
            encoding_note(&Encoding::NotDecoded("br".into())).as_deref(),
            Some("Encoded with br; not decoded")
        );
        assert_eq!(
            encoding_note(&Encoding::Decodable("gzip".into())).as_deref(),
            Some("Compressed with gzip")
        );
        // A compressed body without a decoded copy is never shown as text.
        assert_eq!(
            body_view_for(b"\x1f\x8b\x08", Some("application/json"), Some("gzip")),
            BodyView::Encoded {
                encoding: "gzip".into()
            }
        );
        assert!(matches!(
            body_view_for(b"{}", Some("application/json"), None),
            BodyView::Json(_)
        ));
        // An odd encoding name is made plain.
        assert_eq!(
            encoding_of(Some("x\u{202e}y")),
            Encoding::NotDecoded("xy".into())
        );
    }

    #[test]
    fn query_params_are_decoded_and_capped() {
        assert_eq!(
            query_params("/s?q=a%20b&n=2&flag&x=%E2%9C%93+y&bad=%zz#frag"),
            [
                ("q".to_string(), "a b".to_string()),
                ("n".into(), "2".into()),
                ("flag".into(), String::new()),
                ("x".into(), "✓ y".into()),
                ("bad".into(), "%zz".into()),
            ]
        );
        assert!(query_params("/no-query").is_empty());
        // Invalid UTF-8 after decoding is lossy, never a panic.
        assert_eq!(query_params("/?a=%ff")[0].1, "\u{fffd}");
        let many = format!("/?{}", vec!["a=1"; 2000].join("&"));
        assert_eq!(query_params(&many).len(), 500);
    }

    #[test]
    fn cookies_split_request_and_set_cookie() {
        let req = [h("Cookie", "a=1; b=two; flag"), h("Accept", "*/*")];
        assert_eq!(
            cookies(&req, Side::Request),
            [
                Cookie {
                    name: "a".into(),
                    value: "1".into(),
                    attrs: vec![]
                },
                Cookie {
                    name: "b".into(),
                    value: "two".into(),
                    attrs: vec![]
                },
                Cookie {
                    name: "flag".into(),
                    value: String::new(),
                    attrs: vec![]
                },
            ]
        );
        let res = [
            h("Set-Cookie", "sid=xyz; Path=/; HttpOnly; Secure"),
            h("set-cookie", "theme=dark"),
            h("Cookie", "ignored=1"),
        ];
        let got = cookies(&res, Side::Response);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].name, "sid");
        assert_eq!(got[0].value, "xyz");
        assert_eq!(got[0].attrs, ["Path=/", "HttpOnly", "Secure"]);
        assert_eq!(got[1].name, "theme");
        // The response's Set-Cookie isn't a request cookie, and the other way.
        assert!(cookies(&res[..2], Side::Request).is_empty());
        let many = h("Cookie", &vec!["c=1"; 2000].join("; "));
        assert_eq!(cookies(&[many], Side::Request).len(), 500);
    }

    #[test]
    fn form_urlencoded_is_split() {
        assert_eq!(
            form_fields(
                b"user=al+ice&pw=%21x&empty=",
                "application/x-www-form-urlencoded"
            ),
            Some(vec![
                ("user".to_string(), "al ice".to_string()),
                ("pw".into(), "!x".into()),
                ("empty".into(), String::new()),
            ])
        );
        assert_eq!(form_fields(b"{}", "application/json"), None);
        // Multipart: each part's headers and size, never its contents.
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\x02\r\n--XyZ--\r\n";
        let parts = form_fields(body, "multipart/form-data; boundary=XyZ").expect("parts");
        assert_eq!(
            parts,
            [
                (
                    "Content-Disposition: form-data; name=\"a\"".to_string(),
                    "5 bytes".to_string()
                ),
                (
                    "Content-Disposition: form-data; name=\"f\"; filename=\"x.bin\"; Content-Type: application/octet-stream".into(),
                    "3 bytes".into()
                ),
            ]
        );
        assert_eq!(
            form_fields(body, "multipart/form-data"),
            None,
            "no boundary"
        );
    }

    #[test]
    fn load_more_adds_one_mib() {
        const MIB: u64 = 1024 * 1024;
        let mut p = BodyPager::new(3 * MIB + 5);
        assert_eq!(p.shown, MIB);
        p.load_more();
        assert_eq!(p.shown, 2 * MIB);
        p.load_more();
        p.load_more();
        assert_eq!(p.shown, 3 * MIB + 5, "never past the end");
        assert!(!p.has_more());
        let small = BodyPager::new(10);
        assert_eq!((small.shown, small.has_more()), (10, false));
    }

    // The Traffic tab's exports and the inspector, through its view.

    fn store(dir: &tempfile::TempDir) -> Arc<FlowStore> {
        Arc::new(FlowStore::new(
            dir.path().join("spill"),
            StoreLimits::default(),
        ))
    }

    fn begin(s: &FlowStore, host: &str, headers: Vec<Header>) -> FlowId {
        s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: host.into(),
                path: "/x?q=1".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            headers,
        )
    }

    fn view(s: &Arc<FlowStore>, epoch: u64) -> TrafficView {
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(s), epoch);
        v.pull(s, epoch);
        v
    }

    /// One pass of the tab: commands, the picker asked for, texts drawn.
    fn pass(
        ctx: &egui::Context,
        v: &mut TrafficView,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Option<Pick>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let mut pick = None;
        let input = table::testing::input((1400.0, 1200.0), events);
        let mut output = ctx.run_ui(input, |ui| {
            v.ui(ui, "d", DeviceKind::Research, &mut pick, &mut out)
        });
        output.textures_delta.clear();
        let mut texts = vec![];
        fn walk(shape: &egui::Shape, texts: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(t) => {
                    texts.push((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                _ => {}
            }
        }
        for c in &output.shapes {
            walk(&c.shape, &mut texts);
        }
        (out, pick, texts)
    }

    fn drawn(v: &mut TrafficView) -> Vec<String> {
        let ctx = egui::Context::default();
        pass(&ctx, v, vec![]);
        pass(&ctx, v, vec![])
            .2
            .into_iter()
            .map(|(t, _)| t)
            .collect()
    }

    /// Clicks the last text `label` drawn; the commands and picker.
    fn click(v: &mut TrafficView, label: &str) -> (Vec<Command>, Option<Pick>) {
        let ctx = egui::Context::default();
        pass(&ctx, v, vec![]);
        let (_, _, texts) = pass(&ctx, v, vec![]);
        let at = texts
            .iter()
            .rev()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let (mut out, p1, _) = pass(&ctx, v, down);
        let (more, p2, _) = pass(&ctx, v, up);
        out.extend(more);
        (out, p1.or(p2))
    }

    /// The inspector following `id` on `tab`, `side`, synced and read.
    fn follow(s: &FlowStore, id: FlowId, tab: InspectTab, side: Side) -> Inspector {
        let mut i = Inspector {
            tab,
            side,
            ..Inspector::default()
        };
        i.sync(s, 1, Some(id));
        i.ensure_body(s);
        i
    }

    /// The table's row of `id` changed: the inspector sees its new seq.
    fn row_changed(i: &mut Inspector, s: &FlowStore, id: FlowId) {
        i.row_seq(s.detail(id).expect("flow").summary.seq);
        i.sync(s, 1, Some(id));
        i.ensure_body(s);
    }

    /// A body that grows while it is shown: a row change that leaves it as
    /// it was reads nothing, growth is read at most every
    /// `GROW_THROTTLE`, and then only its new tail.
    #[test]
    fn a_growing_body_is_read_again_only_for_its_new_tail_and_throttled() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "a.test", vec![h("Content-Type", "text/plain")]);
        let mut sink = s.body_sink(id, Side::Request);
        sink.write(b"hello\n");
        let mut i = follow(&s, id, InspectTab::Body, Side::Request);
        assert_eq!(i.work.reads, [(0, 6)]);
        // The response comes: a newer row, the request body unchanged.
        s.respond(id, 200, vec![]);
        row_changed(&mut i, &s, id);
        assert_eq!(i.work.reads, [(0, 6)], "nothing read again");
        // It grows: not read again within the throttle...
        sink.write(b"world\n");
        row_changed(&mut i, &s, id);
        assert_eq!(i.work.reads.len(), 1);
        // ...then only the new part.
        i.age_body();
        row_changed(&mut i, &s, id);
        assert_eq!(i.work.reads, [(0, 6), (6, 6)]);
        let b = i.body.as_ref().expect("held");
        assert_eq!(b.bytes, b"hello\nworld\n");
        assert_eq!(b.lines[1].0, "world");
    }

    /// The Raw view and the form fields are built once per flow version,
    /// not on every frame.
    #[test]
    fn raw_lines_and_form_fields_are_built_once_per_version() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(
            &s,
            "a.test",
            vec![h("Content-Type", "application/x-www-form-urlencoded")],
        );
        let mut sink = s.body_sink(id, Side::Request);
        sink.write(b"a=1&b=2");
        drop(sink);
        let mut v = view(&s, 1);
        let shown = v.visible("d");
        v.click_row(&shown, 0, egui::Modifiers::NONE);
        v.inspector.side = Side::Request;
        v.inspector.tab = InspectTab::Body;
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t == "a = 1"), "{texts:?}");
        drawn(&mut v);
        assert_eq!(v.inspector.work.form_parses, 1);
        v.inspector.tab = InspectTab::Raw;
        drawn(&mut v);
        drawn(&mut v);
        assert_eq!(v.inspector.work.raw_builds, 1);
        // A new version of the flow builds them again.
        s.respond(id, 200, vec![]);
        v.pull(&s, 1);
        drawn(&mut v);
        assert_eq!(v.inspector.work.raw_builds, 2);
    }

    /// A preview belongs to the side (and form) it was made for: switching
    /// sides never shows the response's image under "Request".
    #[test]
    fn an_image_preview_never_shows_under_the_other_side() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let png = b"\x89PNG\r\n\x1a\n0000";
        let id = begin(&s, "a.test", vec![h("Content-Type", "image/png")]);
        let mut req = s.body_sink(id, Side::Request);
        req.write(png);
        drop(req);
        s.respond(id, 200, vec![h("Content-Type", "image/png")]);
        let mut res = s.body_sink(id, Side::Response);
        res.write(png);
        drop(res);
        let mut i = follow(&s, id, InspectTab::Body, Side::Response);
        i.set_preview(Preview::Failed("the response's preview"));
        i.side = Side::Request;
        i.ensure_body(&s);
        assert!(matches!(i.preview, Preview::None), "{:?}", i.preview);
        i.set_preview(Preview::Failed("the request's preview"));
        i.side = Side::Response;
        i.ensure_body(&s);
        assert!(matches!(i.preview, Preview::None), "{:?}", i.preview);
    }

    #[test]
    fn send_to_repeater_from_the_inspector_opens_the_repeater() {
        use crate::panels::traffic::TrafficMode;
        use aemu_core::{RepeaterCommand, RepeaterResponse};
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "api.test", vec![h("Accept", "*/*")]);
        let mut v = view(&s, 1);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        click(&mut v, SEND_TO_REPEATER);
        assert_eq!(v.mode(), TrafficMode::Repeater);
        let t = v.repeater.open_tab().expect("a tab");
        assert_eq!(t.target, "https://api.test");
        assert!(t.editor.head.starts_with("GET /x?q=1 HTTP/1.1\r\n"));
        // Its send, its answer (another window's is not for it) and Copy
        // as cURL of the recorded flow.
        let (out, _) = click(&mut v, "Send");
        let [
            Command::Repeater(RepeaterCommand::Send {
                window,
                tab,
                send_id,
                ..
            }),
        ] = out.as_slice()
        else {
            panic!("{out:?}");
        };
        assert_eq!(window, "d");
        let answer = |w: &str| Event::RepeaterResult {
            window: w.into(),
            tab: *tab,
            send_id: *send_id,
            result: Ok(RepeaterResponse {
                flow: Some(id),
                head: "HTTP/1.1 418 I'm a teapot\r\n".into(),
                body: Vec::new(),
                body_len: 0,
                truncated: false,
                elapsed_ms: 5,
                protocol: aemu_core::Protocol::Http1,
                decoded: aemu_core::BodyDecoding::Plain,
            }),
        };
        v.on_event("d", &answer("other"));
        assert!(!drawn(&mut v).contains(&"HTTP/1.1 418 I'm a teapot".to_owned()));
        v.on_event("d", &answer("d"));
        assert!(drawn(&mut v).contains(&"HTTP/1.1 418 I'm a teapot".to_owned()));
        click(&mut v, "Copy as cURL");
        let copied = v.take_copy().expect("copied");
        assert!(copied.starts_with("curl "), "{copied}");
        // A tunnel offers no Send to Repeater.
        assert!(!is_http_request(&aemu_core::FlowSummary {
            method: "CONNECT".into(),
            path: String::new(),
            ..s.detail(id).unwrap().summary
        }));
    }

    #[test]
    fn copy_as_curl_never_uses_a_session_flow() {
        use aemu_core::{RepeaterCommand, RepeaterResponse};
        let dir = tempfile::tempdir().expect("dir");
        let live = store(&dir);
        let id = begin(&live, "api.test", vec![h("Accept", "*/*")]);
        let mut v = view(&live, 1);
        v.send_to_repeater(id);
        let (out, _) = click(&mut v, "Send");
        let [Command::Repeater(RepeaterCommand::Send { tab, send_id, .. })] = out.as_slice() else {
            panic!("{out:?}");
        };
        // A saved session is shown now; its flow 1 is another request.
        let dir2 = tempfile::tempdir().expect("dir");
        let session = store(&dir2);
        let other = begin(&session, "other.test", vec![h("X-Other", "1")]);
        assert_eq!(other, id, "the same id in another store");
        v.set_source(Arc::clone(&session), 2);
        v.on_event(
            "d",
            &Event::RepeaterResult {
                window: "d".into(),
                tab: *tab,
                send_id: *send_id,
                result: Ok(RepeaterResponse {
                    flow: Some(id),
                    head: "HTTP/1.1 200 OK\r\n".into(),
                    body: Vec::new(),
                    body_len: 0,
                    truncated: false,
                    elapsed_ms: 5,
                    protocol: aemu_core::Protocol::Http1,
                    decoded: aemu_core::BodyDecoding::Plain,
                }),
            },
        );
        click(&mut v, "Copy as cURL");
        let copied = v.take_copy().expect("copied");
        assert!(copied.contains("https://api.test/x?q=1"), "{copied}");
        assert!(!copied.contains("other.test"), "{copied}");
        assert!(!copied.contains("X-Other"), "{copied}");
    }

    #[test]
    fn copy_curl_with_credentials_asks_first() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(
            &s,
            "api.test",
            vec![h("Authorization", "Bearer abc.def.ghi")],
        );
        let clean = begin(&s, "ok.test", vec![h("Accept", "*/*")]);
        let mut v = view(&s, 1);
        // Nothing to hide: copied at once.
        v.copy_curl(clean);
        let copied = v.take_copy().expect("copied");
        assert!(
            copied.starts_with("curl --globoff --url 'https://ok.test/x?q=1'"),
            "{copied}"
        );
        assert!(v.cred_dialog().is_none());
        // Credentials: nothing is copied before the user chooses.
        v.copy_curl(id);
        assert_eq!(v.take_copy(), None);
        let dialog = v.cred_dialog().expect("asks");
        assert!(dialog.found && !dialog.unchecked);
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t == CRED_FOUND), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Copy without credentials"));
        assert!(texts.iter().any(|t| t == "Include them"));
        click(&mut v, "Copy without credentials");
        let copied = v.take_copy().expect("copied");
        assert!(copied.contains("Authorization: [redacted]"), "{copied}");
        assert!(!copied.contains("abc.def.ghi"), "{copied}");
        assert!(v.cred_dialog().is_none());
        // "Include them" is a choice of its own.
        v.copy_curl(id);
        v.answer_dialog(CredChoice::Include);
        assert!(v.take_copy().expect("copied").contains("abc.def.ghi"));
        // A request curl can't take is refused with a plain message.
        let bad = s.begin(
            NewFlow {
                started: OffsetDateTime::UNIX_EPOCH,
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: "bad.test".into(),
                path: "/a\u{1b}b".into(),
                protocol: None,
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        );
        v.copy_curl(bad);
        assert_eq!(v.take_copy(), None);
        let (ok, line) = v.action_line().expect("says why");
        assert!(!ok && line.contains("control characters"), "{line}");
    }

    #[test]
    fn export_selected_har_uses_selection() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin(&s, "a.test", vec![]);
        begin(&s, "b.test", vec![]);
        let c = begin(&s, "c.test", vec![]);
        let mut v = view(&s, 1);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.click_row(&shown, 2, Modifiers::COMMAND);
        v.export_selected(None);
        v.wait_checks();
        let pick = v.take_pick().expect("asks where");
        // Nothing found is not a choice to include, and the export names
        // the store checked.
        let epoch = s.version().0;
        assert_eq!(
            pick,
            Pick::SaveHar {
                ids: vec![a, c],
                credentials: HarCredentials::NoneFound,
                epoch,
            }
        );
        let dest = PathBuf::from("/tmp/x.har");
        let out = pickers::commands_for("d", &pick, vec![dest.clone()]);
        assert!(
            matches!(out.as_slice(), [Command::Proxy(ProxyCommand::ExportHar { ids, credentials: HarCredentials::NoneFound, epoch: e, dest: d })] if ids == &vec![a, c] && d == &dest && *e == epoch),
            "{out:?}"
        );
        // With credentials (or bodies that can't be checked) it asks first,
        // and says which.
        let secret = begin(&s, "s.test", vec![h("Cookie", "sid=1")]);
        s.respond(secret, 200, vec![]);
        let mut sink = s.body_sink(secret, Side::Response);
        sink.write(&[0, 1, 2, 3]);
        sink.close();
        s.finish(secret, FlowState::Complete);
        v.export_har(vec![secret], None);
        v.wait_checks();
        assert_eq!(v.take_pick(), None);
        let d = v.cred_dialog().expect("asks");
        assert!(d.found && d.unchecked);
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t == CRED_FOUND), "{texts:?}");
        assert!(texts.iter().any(|t| t == CRED_UNCHECKED), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Export without credentials"));
        v.answer_dialog(CredChoice::WithoutCredentials);
        assert_eq!(
            v.take_pick(),
            Some(Pick::SaveHar {
                ids: vec![secret],
                credentials: HarCredentials::Redact,
                epoch,
            })
        );
        // "Include them" is its own value.
        v.export_har(vec![secret], None);
        v.wait_checks();
        v.answer_dialog(CredChoice::Include);
        let include = Pick::SaveHar {
            ids: vec![secret],
            credentials: HarCredentials::Include,
            epoch,
        };
        assert_eq!(v.take_pick(), Some(include.clone()));
        // Credentials that appeared after the check: said by the control.
        v.after_pick(&include, true, None);
        v.on_event(
            "d",
            &Event::Saved {
                what: aemu_core::SAVED_HAR_LEFT_OUT.into(),
                path: dest.clone(),
            },
        );
        let (ok, line) = v.action_line().expect("saved");
        assert!(
            ok && line.starts_with("HAR file saved to")
                && line.ends_with(aemu_core::CREDENTIALS_LEFT_OUT),
            "{line}"
        );
        // The export's result shows by the Export control.
        v.after_pick(
            &Pick::SaveHar {
                ids: vec![secret],
                credentials: HarCredentials::Redact,
                epoch,
            },
            true,
            None,
        );
        v.on_event(
            "d",
            &Event::ProxyState {
                device: "d".into(),
                on: false,
                port: None,
                quic_blocked: None,
                error: Some(aemu_core::UserError {
                    title: aemu_core::HAR_EXPORT_FAILED.into(),
                    next_step: "Check the folder.".into(),
                    details: "disk full".into(),
                }),
            },
        );
        let (ok, line) = v.action_line().expect("the error");
        assert!(
            !ok && line.starts_with(aemu_core::HAR_EXPORT_FAILED),
            "{line}"
        );
    }

    #[test]
    fn save_dialog_offers_include_frida_traces() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        begin(&s, "a.test", vec![]);
        let mut v = view(&s, 1);
        v.set_prefs(&aemu_core::TrafficPrefs {
            filters_open: true,
            ..Default::default()
        });
        // No traces: no box, and the save carries none.
        let texts = drawn(&mut v);
        assert!(
            !texts.iter().any(|t| t.starts_with("Include Frida traces")),
            "{texts:?}"
        );
        let (_, pick) = click(&mut v, "Save session…");
        let epoch = s.version().0;
        assert_eq!(
            pick,
            Some(Pick::SaveSession {
                epoch,
                traces_of: None
            })
        );
        // The device has traces: the box shows their number, ticked.
        v.set_traces("d", 2);
        let texts = drawn(&mut v);
        assert!(
            texts.iter().any(|t| t == "Include Frida traces (2)"),
            "{texts:?}"
        );
        let (_, pick) = click(&mut v, "Save session…");
        let pick = pick.expect("asks where");
        assert_eq!(
            pick,
            Pick::SaveSession {
                epoch,
                traces_of: Some("d".into())
            }
        );
        let dest = dir.path().join("t.aemutraffic");
        let out = pickers::commands_for("d", &pick, vec![dest]);
        assert!(
            matches!(out.as_slice(), [Command::Proxy(ProxyCommand::SaveSession { traces_of: Some(d), .. })] if d == "d"),
            "{out:?}"
        );
        // Unticked: the save carries none.
        click(&mut v, "Include Frida traces (2)");
        let (_, pick) = click(&mut v, "Save session…");
        assert_eq!(
            pick,
            Some(Pick::SaveSession {
                epoch,
                traces_of: None
            })
        );
    }

    #[test]
    fn save_and_load_session_buttons_send_commands() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        begin(&s, "a.test", vec![]);
        let mut v = view(&s, 1);
        // The exports live in the Filters and tools section.
        v.set_prefs(&aemu_core::TrafficPrefs {
            filters_open: true,
            ..Default::default()
        });
        let (out, pick) = click(&mut v, "Save session…");
        assert!(out.is_empty());
        let pick = pick.expect("asks where");
        let epoch = s.version().0;
        assert_eq!(
            pick,
            Pick::SaveSession {
                epoch,
                traces_of: None
            }
        );
        let dest = dir.path().join("new.aemutraffic");
        assert_eq!(pickers::refusal(&pick, std::slice::from_ref(&dest)), None);
        let out = pickers::commands_for("d", &pick, vec![dest.clone()]);
        assert!(
            matches!(out.as_slice(), [Command::Proxy(ProxyCommand::SaveSession { epoch: e, dest: p, .. })] if p == &dest && *e == epoch)
        );
        // An existing file is never written over: said by the Save control.
        std::fs::write(&dest, b"x").expect("write");
        let refused = pickers::refusal(&pick, std::slice::from_ref(&dest)).expect("refused");
        v.after_pick(&pick, true, Some(refused));
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t == refused), "{texts:?}");
        // Saved: the path shows there too.
        v.after_pick(&pick, true, None);
        v.on_event(
            "d",
            &Event::Saved {
                what: aemu_core::SAVED_SESSION.into(),
                path: dest.clone(),
            },
        );
        let (ok, line) = v.action_line().expect("saved");
        assert!(ok && line.contains("new.aemutraffic"), "{line}");
        // A failed save shows its error there.
        v.after_pick(&pick, true, None);
        v.on_event(
            "d",
            &Event::Error(aemu_core::UserError {
                title: aemu_core::SESSION_SAVE_FAILED.into(),
                next_step: String::new(),
                details: "body unreadable".into(),
            }),
        );
        let (ok, line) = v.action_line().expect("error");
        assert!(!ok && line.contains("body unreadable"), "{line}");
        let (_, pick) = click(&mut v, "Open session…");
        let pick = pick.expect("asks which");
        assert_eq!(pick, Pick::OpenSession);
        let out = pickers::commands_for("d", &pick, vec![dest.clone()]);
        assert!(
            matches!(out.as_slice(), [Command::Proxy(ProxyCommand::LoadSession(p))] if p == &dest)
        );
        // Cancelled: nothing is sent, nothing waits.
        assert!(pickers::commands_for("d", &pick, vec![]).is_empty());
        v.after_pick(&pick, false, None);
        assert_eq!(v.action_line(), None);
    }

    #[test]
    fn loaded_session_banner_and_read_only() {
        let dir = tempfile::tempdir().expect("dir");
        let live = store(&dir);
        begin(&live, "live.test", vec![]);
        let saved_dir = tempfile::tempdir().expect("dir");
        let path = saved_dir.path().join("s.aemutraffic");
        aemu_core::save_session(&live, &live.ids(), &path, "test").expect("save");
        let (session, _) =
            aemu_core::load_session(&path, saved_dir.path().join("spill")).expect("load");
        let session = Arc::new(session);
        let mut v = view(&session, 2);
        // The exports live in the Filters and tools section.
        v.set_prefs(&aemu_core::TrafficPrefs {
            filters_open: true,
            ..Default::default()
        });
        v.on_event(
            "d",
            &Event::SessionLoaded {
                file: "s.aemutraffic".into(),
                flows: 1,
                skipped: 0,
                traces: 0,
                trace_lines_skipped: 0,
            },
        );
        let texts = drawn(&mut v);
        let banner = "Saved session: s.aemutraffic — read-only";
        assert!(texts.iter().any(|t| t == banner), "{texts:?}");
        // Clear flows is off; Close session goes back to live traffic.
        let (out, _) = click(&mut v, crate::panels::traffic::CLEAR_FLOWS);
        assert!(out.is_empty());
        let (out, _) = click(&mut v, "Close session");
        assert!(
            matches!(out.as_slice(), [Command::Proxy(ProxyCommand::CloseSession)]),
            "{out:?}"
        );
        // Back on the live store: no banner.
        v.set_source(Arc::clone(&live), 3);
        let texts = drawn(&mut v);
        assert!(!texts.iter().any(|t| t == banner), "{texts:?}");
    }

    #[test]
    fn inspector_forgets_a_flow_lost_to_a_store_switch() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "a.test", vec![h("Accept", "*/*")]);
        s.respond(id, 200, vec![h("Content-Type", "text/plain")]);
        let mut sink = s.body_sink(id, Side::Response);
        sink.write(b"hello body");
        sink.close();
        s.finish(id, FlowState::Complete);
        let mut v = view(&s, 1);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.inspector.tab = InspectTab::Body;
        v.inspector.side = Side::Response;
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t.contains("hello body")), "{texts:?}");
        assert!(v.inspector.has_cache());
        // Clear races the inspector: the store's epoch changes and the flow
        // is gone. The cached detail and body go; it says so.
        s.clear();
        v.inspector.sync(&s, 1, Some(id));
        assert!(!v.inspector.has_cache());
        assert!(v.inspector.is_gone());
        // A page read that finds the flow gone (a closed session's folder
        // removed under it) says so too, and drops what it had.
        let id2 = begin(&s, "b.test", vec![]);
        s.respond(id2, 200, vec![]);
        let mut sink = s.body_sink(id2, Side::Response);
        sink.write(&vec![b'a'; 3 * 1024 * 1024]);
        sink.close();
        s.finish(id2, FlowState::Complete);
        v.inspector.sync(&s, 1, Some(id2));
        v.inspector.ensure_body(&s);
        assert!(v.inspector.has_cache() && !v.inspector.is_gone());
        s.clear();
        v.inspector.load_more(&s);
        assert!(v.inspector.is_gone());
        assert!(!v.inspector.has_cache());
        // Drawn: the message, no stale text.
        v.pull(&s, 1);
        let texts = drawn(&mut v);
        assert!(!texts.iter().any(|t| t.contains("hello body")), "{texts:?}");
    }

    /// A flow whose request a rule changed: the device's
    /// `User-Agent: device` went out as `User-Agent: AndroidEmulator-test`.
    fn edited(s: &FlowStore) -> FlowId {
        let id = begin(s, "a.test", vec![h("User-Agent", "device")]);
        let head = aemu_core::RequestHead {
            method: "GET".into(),
            target: "/x?q=1".into(),
            headers: vec![h("User-Agent", "AndroidEmulator-test")],
        };
        let original = aemu_core::Original {
            body_changed: false,
            head: "GET /x?q=1 HTTP/1.1\r\nUser-Agent: device\r\n".into(),
            body: None,
        };
        s.edit_request(
            id,
            &head,
            aemu_core::EditMark {
                rules: true,
                hand: false,
            },
            Some(original),
            &["Set the User-Agent".to_string()],
        );
        id
    }

    #[test]
    fn inspector_toggles_original_and_edited() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        edited(&s);
        let mut v = view(&s, 1);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.inspector.tab = InspectTab::Headers;
        v.inspector.side = Side::Request;
        let texts = drawn(&mut v);
        let wire = "User-Agent: AndroidEmulator-test";
        let device = "User-Agent: device";
        assert!(texts.iter().any(|t| t == wire), "{texts:?}");
        assert!(!texts.iter().any(|t| t == device), "{texts:?}");
        click(&mut v, "Original");
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t == device), "{texts:?}");
        assert!(!texts.iter().any(|t| t == wire), "{texts:?}");
        // The Raw tab shows the original too.
        v.inspector.tab = InspectTab::Raw;
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t.contains(device)), "{texts:?}");
        // The response wasn't changed: no toggle there.
        v.inspector.side = Side::Response;
        let texts = drawn(&mut v);
        assert!(!texts.iter().any(|t| t == "Original"), "{texts:?}");
        v.inspector.side = Side::Request;
        v.inspector.tab = InspectTab::Headers;
        click(&mut v, "Edited");
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t == wire), "{texts:?}");
    }

    #[test]
    fn edit_chips_name_the_rules() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = edited(&s);
        s.note_rules(
            id,
            &[
                aemu_core::RULES_TIMED_OUT.to_string(),
                aemu_core::BodySkip::Large.note().to_string(),
            ],
        );
        let d = s.detail(id).expect("flow");
        assert_eq!(edit_chips(&d), ["Edited by rules: Set the User-Agent"]);
        assert_eq!(
            rule_notes(&d),
            [
                aemu_core::RULES_TIMED_OUT,
                aemu_core::BodySkip::Large.note()
            ]
        );
        // Edited by hand at a breakpoint too, and auto-forwarded there.
        let head = aemu_core::RequestHead {
            method: "GET".into(),
            target: "/x?q=1".into(),
            headers: vec![h("User-Agent", "mine")],
        };
        s.edit_request(
            id,
            &head,
            aemu_core::EditMark {
                rules: false,
                hand: true,
            },
            None,
            &[],
        );
        s.set_hold(id, Side::Response, aemu_core::HoldOutcome::AutoForwarded);
        let d = s.detail(id).expect("flow");
        assert_eq!(
            edit_chips(&d),
            ["Edited by rules: Set the User-Agent", "Edited by you"]
        );
        assert_eq!(hold_lines(&d, 120), ["Response auto-forwarded after 2 min"]);
        // A note is never shown as a rule's name; the inspector draws all.
        let mut v = view(&s, 1);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        let texts = drawn(&mut v);
        for want in [
            "Edited by rules: Set the User-Agent",
            "Edited by you",
            aemu_core::RULES_TIMED_OUT,
            "Response auto-forwarded after 2 min",
        ] {
            assert!(texts.iter().any(|t| t == want), "{want} in {texts:?}");
        }
    }

    // The Messages and HTTP/2 tabs.

    fn summary_of(s: &FlowStore, id: FlowId) -> aemu_core::FlowSummary {
        s.detail(id).expect("flow").summary
    }

    #[test]
    fn messages_tab_only_for_websocket_flows() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "a.test", vec![]);
        let plain = summary_of(&s, id);
        assert_eq!(InspectTab::tabs_for(&plain), InspectTab::ALL);
        let mut ws = plain.clone();
        ws.scheme = "wss".into();
        let tabs = InspectTab::tabs_for(&ws);
        assert_eq!(tabs.last(), Some(&InspectTab::Messages));
        assert_eq!(InspectTab::Messages.label(), "Messages");
        assert!(!tabs.contains(&InspectTab::Http2));
        // A flow that carried messages is one, whatever its scheme says.
        let mut counted = plain;
        counted.ws_messages = 3;
        assert!(InspectTab::tabs_for(&counted).contains(&InspectTab::Messages));
    }

    #[test]
    fn h2_tab_only_for_h2_flows() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "a.test", vec![]);
        let mut flow = summary_of(&s, id);
        assert!(!InspectTab::tabs_for(&flow).contains(&InspectTab::Http2));
        flow.protocol = Some(Protocol::Http2);
        let tabs = InspectTab::tabs_for(&flow);
        assert_eq!(tabs.last(), Some(&InspectTab::Http2));
        assert_eq!(InspectTab::Http2.label(), "HTTP/2");
        assert!(!tabs.contains(&InspectTab::Messages));
    }

    #[test]
    fn frame_note_is_shown() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "a.test", vec![]);
        let mut d = s.detail(id).expect("flow");
        d.summary.protocol = Some(Protocol::Http2);
        d.trailers = vec![h("grpc-status", "5"), h("grpc-message", "not%20found")];
        let rows = vec![d.summary.clone()];
        let lines = h2_lines(&d, &rows);
        assert!(
            lines.contains(
                &"Frame details (SETTINGS, flow control, priorities) aren't visible through the proxy."
                    .to_string()
            ),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.starts_with(":method")), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("5") && l.contains("not found")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("Peak")), "{lines:?}");
    }

    /// An HTTP/2 flow on connection 1 of device "d", `at_ms` after a fixed
    /// time.
    fn begin_h2(s: &FlowStore, path: &str, at_ms: u64) -> FlowId {
        s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time")
                    + std::time::Duration::from_millis(at_ms),
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: "api.example.com".into(),
                path: path.into(),
                protocol: Some(Protocol::Http2),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        )
    }

    #[test]
    fn clicking_a_stream_selects_its_flow() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "/first", 0);
        let b = begin_h2(&s, "/second", 20);
        let mut v = view(&s, 1);
        let shown = v.visible("d");
        let row = shown
            .iter()
            .position(|&i| v.rows()[i].id == a)
            .expect("row");
        v.click_row(&shown, row, Modifiers::NONE);
        v.inspector.tab = InspectTab::Http2;
        let texts = drawn(&mut v);
        assert!(texts.iter().any(|t| t == "This request"), "{texts:?}");
        assert_eq!(v.selected_ids().iter().copied().collect::<Vec<_>>(), [a]);
        click(&mut v, "/second");
        assert_eq!(v.selected_ids().iter().copied().collect::<Vec<_>>(), [b]);
        // The inspector follows: the other stream is now "This request".
        let texts = drawn(&mut v);
        assert!(
            texts.iter().any(|t| t.contains("api.example.com/second")),
            "{texts:?}"
        );
    }

    #[test]
    fn a_stream_hidden_by_the_filter_is_shown_when_clicked() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "/first", 0);
        let b = begin_h2(&s, "/second", 20);
        let mut v = view(&s, 1);
        v.set_query("path:/first");
        let ids = |v: &mut TrafficView| -> Vec<FlowId> {
            let rows = v.rows().to_vec();
            v.visible("d").iter().map(|&i| rows[i].id).collect()
        };
        assert_eq!(ids(&mut v), [a]);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.inspector.tab = InspectTab::Http2;
        drawn(&mut v);
        click(&mut v, "/second");
        // The filter that hid it went, and it is the one chosen.
        assert_eq!(v.selected_ids().iter().copied().collect::<Vec<_>>(), [b]);
        assert!(ids(&mut v).contains(&b), "{:?}", ids(&mut v));
        let texts = drawn(&mut v);
        assert!(
            texts.iter().any(|t| t.contains("api.example.com/second")),
            "{texts:?}"
        );
    }

    #[test]
    fn copy_as_text_copies_the_h2_lines() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "/first", 0);
        let mut v = view(&s, 1);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.inspector.tab = InspectTab::Http2;
        click(&mut v, "Copy as text");
        let d = s.detail(a).expect("flow");
        let rows = vec![d.summary.clone()];
        assert_eq!(v.take_copy(), Some(h2_lines(&d, &rows).join("\n")));
    }

    #[test]
    fn h2_tab_builds_once_per_change() {
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "a.test", vec![]);
        let mut d = s.detail(id).expect("flow");
        d.summary.protocol = Some(Protocol::Http2);
        let mut rows = vec![d.summary.clone()];
        let mut i = Inspector::default();
        let t0 = Instant::now();
        for _ in 0..50 {
            i.h2_cached(&d, &rows, t0);
        }
        assert_eq!(i.work.h2_builds, 1, "frames with nothing new build nothing");
        // A change inside the second waits; the old lines stay.
        let mut other = rows[0].clone();
        other.id = FlowId(99);
        rows.push(other);
        i.h2_cached(&d, &rows, t0 + Duration::from_millis(300));
        assert_eq!(i.work.h2_builds, 1);
        // After the second it is built once, however many frames follow.
        for _ in 0..10 {
            i.h2_cached(&d, &rows, t0 + Duration::from_millis(1500));
        }
        assert_eq!(i.work.h2_builds, 2);
        // Another flow builds at once.
        let mut d2 = d.clone();
        d2.summary.id = FlowId(77);
        i.h2_cached(&d2, &rows, t0 + Duration::from_millis(1600));
        assert_eq!(i.work.h2_builds, 3);
    }

    #[test]
    fn overview_says_who_changed_it() {
        let dir = tempfile::tempdir().expect("dir");
        let s = FlowStore::new(dir.path().join("spill"), StoreLimits::default());
        let id = s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                device: "d".into(),
                conn: 1,
                method: "POST".into(),
                scheme: "https".into(),
                host: "a.test".into(),
                path: "/x".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        );
        let mut row = s.summaries_since(0, 10).rows.remove(0);
        assert_eq!(row.id, id);
        assert_eq!(changed_text(&row), None);
        row.req_edit.hand = true;
        assert_eq!(
            changed_text(&row).as_deref(),
            Some("By you in Intercept (request)")
        );
        row.res_edit.hand = true;
        assert_eq!(
            changed_text(&row).as_deref(),
            Some("By you in Intercept (request, response)")
        );
        row.req_edit.hand = false;
        row.res_edit.hand = false;
        row.res_edit.rules = true;
        assert_eq!(
            changed_text(&row).as_deref(),
            Some("By rules or Remove HSTS (response)")
        );
        row.req_edit.hand = true;
        assert_eq!(
            changed_text(&row).as_deref(),
            Some("By you in Intercept (request); By rules or Remove HSTS (response)")
        );
        // The Overview shows it as a row.
        let ctx = egui::Context::default();
        let mut detail = s.detail(id).expect("detail");
        detail.summary = row;
        let mut texts = vec![];
        for _ in 0..2 {
            let input = table::testing::input((900.0, 600.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                let p = crate::theme::palette_of(ui);
                overview(
                    ui,
                    &detail,
                    34,
                    false,
                    &p,
                    (&[], &[]),
                    (&aemu_core::Highlighter::empty(), &mut TextMarks::default()),
                );
            });
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>();
        }
        assert!(texts.iter().any(|t| t == "Changed"), "{texts:?}");
        assert!(
            texts
                .iter()
                .any(|t| t == "By you in Intercept (request); By rules or Remove HSTS (response)"),
            "{texts:?}"
        );
    }

    #[test]
    fn inspector_lists_the_same_explanations() {
        use aemu_core::{Finding, FindingKind, Where};
        let dir = tempfile::tempdir().expect("dir");
        let s = FlowStore::new(dir.path().join("spill"), StoreLimits::default());
        let id = s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "http".into(),
                host: "a.test".into(),
                path: "/x".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        );
        let detail = s.detail(id).expect("detail");
        let kinds = [
            (FindingKind::Cleartext, "cleartext", Where::Url),
            (
                FindingKind::CookieNoHttpOnly,
                "cookie-no-httponly",
                Where::Cookie("sid".into()),
            ),
            (FindingKind::Secret, "aws-access-key", Where::Body),
            (FindingKind::VerboseError, "verbose-error", Where::Body),
            (
                FindingKind::ServerVersion,
                "server-version",
                Where::Header("server".into()),
            ),
            (
                FindingKind::MissingHsts,
                "missing-hsts",
                Where::Missing("Strict-Transport-Security".into()),
            ),
        ];
        let list: Vec<Finding> = kinds
            .into_iter()
            .map(|(kind, rule, at)| Finding {
                kind,
                side: Side::Response,
                at,
                rule,
            })
            .collect();
        let ctx = egui::Context::default();
        let mut texts = vec![];
        for _ in 0..2 {
            let input = table::testing::input((900.0, 1200.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                let p = crate::theme::palette_of(ui);
                overview(
                    ui,
                    &detail,
                    34,
                    false,
                    &p,
                    (&list, &[]),
                    (&aemu_core::Highlighter::empty(), &mut TextMarks::default()),
                );
            });
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>();
        }
        assert!(texts.iter().any(|t| t == "Findings"), "{texts:?}");
        let (shown, more) = super::super::finding_explain::explain(&list);
        let tip = crate::panels::traffic::findings_tip(
            &list,
            egui::FontId::proportional(13.0),
            egui::Color32::WHITE,
            egui::Color32::GRAY,
        );
        for e in &shown {
            for part in [e.title.as_str(), e.why, e.seen.as_str()] {
                assert!(texts.iter().any(|t| t == part), "{part}: {texts:?}");
                assert!(tip.text.contains(part), "the hover says {part} too");
            }
        }
        let line = super::super::finding_explain::more_line(more);
        assert!(texts.contains(&line), "{texts:?}");
        // No findings: no section.
        let mut texts = vec![];
        for _ in 0..2 {
            let input = table::testing::input((900.0, 1200.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                let p = crate::theme::palette_of(ui);
                overview(
                    ui,
                    &detail,
                    34,
                    false,
                    &p,
                    (&[], &[]),
                    (&aemu_core::Highlighter::empty(), &mut TextMarks::default()),
                );
            });
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>();
        }
        assert!(!texts.iter().any(|t| t == "Findings"), "{texts:?}");
    }

    #[test]
    fn inspector_lists_the_flows_technologies() {
        use aemu_core::{Finding, FindingKind, Side, Where};
        let tech = |name: &'static str| Finding {
            kind: FindingKind::Technology,
            side: Side::Response,
            at: Where::Header("server".into()),
            rule: name,
        };
        let list = [tech("nginx"), tech("Cloudflare"), tech("nginx")];
        assert_eq!(
            technologies_line(&list).as_deref(),
            Some("Technologies: nginx, Cloudflare")
        );
        assert_eq!(technologies_line(&[]), None);
        let many: Vec<Finding> = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j\u{202e}"]
            .into_iter()
            .map(tech)
            .collect();
        let line = technologies_line(&many).expect("line");
        assert!(line.ends_with(" … 2 more"), "{line}");
        assert!(!line.contains('\u{202e}'));
        // Drawn under the findings, with no findings too.
        let dir = tempfile::tempdir().expect("dir");
        let s = FlowStore::new(dir.path().join("spill"), StoreLimits::default());
        let id = s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "http".into(),
                host: "a.test".into(),
                path: "/x".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        );
        let detail = s.detail(id).expect("detail");
        let ctx = egui::Context::default();
        let mut texts = vec![];
        for _ in 0..2 {
            let input = table::testing::input((900.0, 1200.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                let p = crate::theme::palette_of(ui);
                overview(
                    ui,
                    &detail,
                    34,
                    false,
                    &p,
                    (&[], &list),
                    (&aemu_core::Highlighter::empty(), &mut TextMarks::default()),
                );
            });
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect::<Vec<_>>();
        }
        assert!(
            texts.iter().any(|t| t == "Technologies: nginx, Cloudflare"),
            "{texts:?}"
        );
    }

    /// The texts drawn while the pointer rests on the last text `label`
    /// drawn, and then at `away`, with the Headers tab of the request of
    /// `v`'s first flow shown.
    fn hover_then_away(
        v: &mut TrafficView,
        label: &str,
        away: egui::Pos2,
    ) -> (Vec<String>, Vec<String>) {
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|s| {
            s.interaction.tooltip_delay = 0.0;
            s.interaction.show_tooltips_only_when_still = false;
        });
        pass(&ctx, v, vec![]);
        let (_, _, texts) = pass(&ctx, v, vec![]);
        let at = texts
            .iter()
            .rev()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let mut on = vec![];
        for _ in 0..4 {
            on = pass(&ctx, v, vec![egui::Event::PointerMoved(at)]).2;
        }
        let mut off = vec![];
        for _ in 0..3 {
            off = pass(&ctx, v, vec![egui::Event::PointerMoved(away)]).2;
        }
        let plain = |t: Vec<(String, egui::Rect)>| t.into_iter().map(|(t, _)| t).collect();
        (plain(on), plain(off))
    }

    fn edited_headers_view(s: &Arc<FlowStore>) -> TrafficView {
        edited(s);
        let mut v = view(s, 1);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.inspector.tab = InspectTab::Headers;
        v.inspector.side = Side::Request;
        v
    }

    #[test]
    fn changed_header_is_highlighted_with_original_and_new_in_hover() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let mut v = edited_headers_view(&s);
        let wire = "User-Agent: AndroidEmulator-test";
        let (on, _) = hover_then_away(&mut v, wire, egui::pos2(5.0, 5.0));
        for want in ["Original:", "User-Agent: device", "Now:"] {
            assert!(on.iter().any(|t| t == want), "{want} in {on:?}");
        }
        assert!(on.iter().filter(|t| *t == wire).count() >= 2, "{on:?}");
        // Marked: the changed value's words in red, with its change.
        let marks = changes::header_marks(
            &[h("User-Agent", "device")],
            &[h("User-Agent", "AndroidEmulator-test")],
        );
        assert_eq!(
            marks.line(0),
            Some(&changes::Change::new(
                Some("User-Agent: device"),
                Some(wire)
            ))
        );
        // Shown as it went on (the Original toggle off) only.
        assert!(v.inspector.changes.is_some());
    }

    #[test]
    fn added_and_removed_headers_are_marked() {
        let marks = changes::header_marks(
            &[h("A", "1"), h("B", "2"), h("b", "3")],
            &[h("a", "9"), h("C", "1"), h("B", "2")],
        );
        assert_eq!(
            marks.lines.get(&0),
            Some(&changes::Change::new(Some("A: 1"), Some("a: 9")))
        );
        assert_eq!(
            marks.lines.get(&1),
            Some(&changes::Change::new(None, Some("C: 1")))
        );
        assert_eq!(marks.lines.get(&2), None, "B: 2 kept");
        // `b: 3` came after `B: 2`, the last header now: after the end.
        assert_eq!(
            marks.removed,
            [(3, changes::Change::new(Some("b: 3"), None))]
        );
        // Of two headers of a name, deleting the first marks only it.
        let first_gone = changes::header_marks(
            &[h("Set-Cookie", "a=1"), h("Set-Cookie", "b=2")],
            &[h("Set-Cookie", "b=2")],
        );
        assert!(first_gone.lines.is_empty(), "{first_gone:?}");
        assert_eq!(
            first_gone.removed,
            [(0, changes::Change::new(Some("Set-Cookie: a=1"), None))]
        );
        // Drawn: the removed one is a thin bar, the others tinted.
        let lines: Vec<(String, Vec<Hit>)> = ["a: 9", "C: 1", "B: 2"]
            .iter()
            .map(|t| (t.to_string(), vec![]))
            .collect();
        let rects = |marks: Option<&changes::Marks>| {
            let ctx = egui::Context::default();
            let mut rects = vec![];
            for _ in 0..2 {
                let input = table::testing::input((600.0, 400.0), vec![]);
                let mut output = ctx.run_ui(input, |ui| {
                    let p = theme::palette_of(ui);
                    text_lines_marked(ui, ("t", "t"), &lines, &[], marks, None, 300.0, &p);
                });
                output.textures_delta.clear();
                rects = output
                    .shapes
                    .iter()
                    .filter_map(|c| match &c.shape {
                        egui::Shape::Rect(r) => Some(r.rect),
                        _ => None,
                    })
                    .collect::<Vec<egui::Rect>>();
            }
            rects
        };
        let (plain, marked) = (rects(None), rects(Some(&marks)));
        let thin = |r: &[egui::Rect]| r.iter().filter(|r| r.height() <= 2.5).count();
        let tall = |r: &[egui::Rect]| r.iter().filter(|r| r.height() > 10.0).count();
        assert_eq!(thin(&marked) - thin(&plain), 1, "one removed header");
        assert_eq!(tall(&marked), tall(&plain), "no row tint");
        // The changed value and the added header are red.
        let red: Vec<String> = red_of(&draw_marked(&lines, &marks))
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        assert_eq!(red, ["a", "9", "C: 1"], "{red:?}");
    }

    /// The shapes of `lines` drawn with `marks` (after a pass that lays
    /// them out), with the pointer at `pointer`.
    fn draw_marked_at(
        lines: &[(String, Vec<Hit>)],
        marks: &changes::Marks,
        pointer: Option<egui::Pos2>,
    ) -> (Vec<egui::Shape>, egui::Color32) {
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|s| {
            s.interaction.tooltip_delay = 0.0;
            s.interaction.show_tooltips_only_when_still = false;
        });
        let mut shapes = vec![];
        let mut bg = egui::Color32::TRANSPARENT;
        for _ in 0..4 {
            let events = pointer.map(egui::Event::PointerMoved).into_iter().collect();
            let input = table::testing::input((600.0, 400.0), events);
            let mut output = ctx.run_ui(input, |ui| {
                let p = theme::palette_of(ui);
                bg = change_bg(&p);
                text_lines_marked(ui, ("t", "t"), lines, &[], Some(marks), None, 300.0, &p);
            });
            output.textures_delta.clear();
            shapes = output.shapes.into_iter().map(|c| c.shape).collect();
        }
        (shapes, bg)
    }

    fn draw_marked(
        lines: &[(String, Vec<Hit>)],
        marks: &changes::Marks,
    ) -> (Vec<egui::Shape>, egui::Color32) {
        draw_marked_at(lines, marks, None)
    }

    /// The texts drawn on the change background, each with a point on its
    /// first character.
    fn red_of((shapes, bg): &(Vec<egui::Shape>, egui::Color32)) -> Vec<(String, egui::Pos2)> {
        let mut out = vec![];
        fn texts<'a>(s: &'a egui::Shape, out: &mut Vec<&'a egui::epaint::TextShape>) {
            match s {
                egui::Shape::Text(t) => out.push(t),
                egui::Shape::Vec(v) => v.iter().for_each(|s| texts(s, out)),
                _ => {}
            }
        }
        let mut all = vec![];
        shapes.iter().for_each(|s| texts(s, &mut all));
        for t in all {
            let job = &t.galley.job;
            for sec in job.sections.iter().filter(|x| x.format.background == *bg) {
                let (from, to) = (sec.byte_range.start.0, sec.byte_range.end.0);
                let text = job.text[from..to].to_string();
                let k = job.text[..from].chars().count();
                let row = &t.galley.rows[0];
                let g = &row.row.glyphs[k];
                let at = t.pos
                    + row.pos.to_vec2()
                    + g.pos.to_vec2()
                    + egui::vec2(g.advance_width / 2.0, -g.font_ascent / 3.0);
                out.push((text, at));
            }
        }
        out
    }

    fn plain_lines(texts: &[&str]) -> Vec<(String, Vec<Hit>)> {
        texts.iter().map(|t| (t.to_string(), vec![])).collect()
    }

    #[test]
    fn only_changed_span_is_highlighted_in_a_header_value() {
        let marks = changes::header_marks(
            &[h("User-Agent", "Mozilla/5.0 device build/1")],
            &[h("User-Agent", "Mozilla/5.0 mine build/1")],
        );
        let line = "User-Agent: Mozilla/5.0 mine build/1";
        let spans = marks.spans_of(0, line).expect("changed");
        let parts: Vec<&str> = spans.iter().map(|r| &line[r.clone()]).collect();
        assert_eq!(parts, ["mine"]);
        let red = red_of(&draw_marked(&plain_lines(&[line]), &marks));
        assert_eq!(
            red.into_iter().map(|(t, _)| t).collect::<Vec<_>>(),
            ["mine"]
        );
        // Past the cap the whole value is marked.
        let long = "x".repeat(changes::SPAN_CAP + 1);
        let one: Vec<std::ops::Range<usize>> = std::iter::once(0..1).collect();
        assert_eq!(changes::changed_spans(&long, "y"), one);
    }

    #[test]
    fn body_line_highlights_changed_words_only() {
        let was = ["{", "  \"a\": 1, \"name\": \"device\", \"b\": 2", "}"];
        let now = ["{", "  \"a\": 9, \"name\": \"device\", \"b\": 3", "}"];
        let marks = changes::text_marks(&was, &now).expect("compared");
        let red = red_of(&draw_marked(&plain_lines(&now), &marks));
        assert_eq!(
            red.into_iter().map(|(t, _)| t).collect::<Vec<_>>(),
            ["9", "3"]
        );
    }

    #[test]
    fn request_line_with_only_removed_words_is_marked_whole() {
        let line = "GET https://a.test/x HTTP/1.1";
        assert!(changes::changed_spans("GET https://a.test/x?q=1 HTTP/1.1", line).is_empty());
        let ctx = egui::Context::default();
        let c = changes::Change::new(Some("GET /x?q=1"), Some("GET /x"));
        let mut bg = egui::Color32::TRANSPARENT;
        let mut output = ctx.run_ui(table::testing::input((600.0, 400.0), vec![]), |ui| {
            let p = theme::palette_of(ui);
            bg = change_bg(&p);
            marked_label(ui, RichText::new(line).monospace(), &c, Some(&[]), &p);
        });
        output.textures_delta.clear();
        let shapes: Vec<egui::Shape> = output.shapes.into_iter().map(|c| c.shape).collect();
        let red: Vec<String> = red_of(&(shapes, bg)).into_iter().map(|(t, _)| t).collect();
        assert_eq!(red, [line], "marked whole");
    }

    /// The WCAG contrast ratio of two opaque colours.
    fn contrast(a: egui::Color32, b: egui::Color32) -> f32 {
        let lum = |c: egui::Color32| {
            let ch = |v: u8| {
                let v = f32::from(v) / 255.0;
                if v <= 0.040_45 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
        };
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    #[test]
    fn secret_inside_red_span_keeps_contrast_and_marking() {
        let was = "Authorization: Bearer abcdefghijklmnop0001";
        let now = "Authorization: Bearer abcdefghijklmnop0002";
        let hits = hits_of(now);
        assert!(!hits.is_empty(), "a Bearer token is a secret hit");
        let spans = changes::changed_spans(was, now);
        assert_eq!(
            spans.iter().map(|r| &now[r.clone()]).collect::<Vec<_>>(),
            ["abcdefghijklmnop0002"]
        );
        let font = egui::FontId::monospace(12.0);
        for p in [theme::DARK, theme::LIGHT] {
            assert!(
                contrast(change_text(&p), change_bg(&p)) >= 4.5,
                "text on red"
            );
            let mut job = message_job(now, &hits, &font, p.text, &p);
            paint_spans(&mut job, &spans, &p);
            let red: Vec<_> = job
                .sections
                .iter()
                .filter(|s| s.format.background == change_bg(&p))
                .collect();
            assert_eq!(red.len(), 1, "{:?}", job.sections);
            let f = &red[0].format;
            assert!(
                contrast(f.color, f.background) >= 4.5,
                "{:?} on {:?}",
                f.color,
                f.background
            );
            assert_eq!(
                f.underline,
                egui::Stroke::new(2.0, p.warn),
                "still marked a secret"
            );
            // The rest of the hit keeps its amber look.
            assert!(job.sections.iter().any(|s| s.format.background == p.warn));
        }
    }

    #[test]
    fn multibyte_words_get_their_own_spans() {
        let (was, now) = ("naïve café 東京", "naïf café 大阪");
        let spans = changes::changed_spans(was, now);
        let parts: Vec<&str> = spans.iter().map(|r| &now[r.clone()]).collect();
        assert_eq!(parts, ["naïf", "大阪"]);
    }

    #[test]
    fn inserted_line_is_wholly_highlighted() {
        let now = ["a", "a new line", "b"];
        let marks = changes::text_marks(&["a", "b"], &now).expect("compared");
        let all: Vec<std::ops::Range<usize>> = std::iter::once(0..now[1].len()).collect();
        assert_eq!(marks.spans_of(1, now[1]), Some(all));
        let red = red_of(&draw_marked(&plain_lines(&now), &marks));
        assert_eq!(
            red.into_iter().map(|(t, _)| t).collect::<Vec<_>>(),
            ["a new line"]
        );
    }

    #[test]
    fn no_underline_is_drawn() {
        let now = ["a", "b 2", "c"];
        let marks = changes::text_marks(&["a", "b 1", "x", "c"], &now).expect("compared");
        assert_eq!(marks.removed.len(), 1);
        let (shapes, _) = draw_marked(&plain_lines(&now), &marks);
        fn flat<'a>(s: &'a egui::Shape, out: &mut Vec<&'a egui::Shape>) {
            match s {
                egui::Shape::Vec(v) => v.iter().for_each(|s| flat(s, out)),
                s => out.push(s),
            }
        }
        let mut all = vec![];
        shapes.iter().for_each(|s| flat(s, &mut all));
        assert!(
            !all.iter()
                .any(|s| matches!(s, egui::Shape::LineSegment { .. } | egui::Shape::Path(_))),
            "no underline"
        );
        let rects: Vec<egui::Rect> = all
            .iter()
            .filter_map(|s| match s {
                egui::Shape::Rect(r) => Some(r.rect),
                _ => None,
            })
            .collect();
        // Only the removed line's thin gutter bar.
        assert_eq!(
            rects.iter().filter(|r| r.height() <= 2.5).count(),
            1,
            "{rects:?}"
        );
        let plain = draw_marked(&plain_lines(&now), &changes::Marks::default()).0;
        let mut plain_all = vec![];
        plain.iter().for_each(|s| flat(s, &mut plain_all));
        let tall = |v: &[&egui::Shape]| {
            v.iter()
                .filter(|s| matches!(s, egui::Shape::Rect(r) if r.rect.height() > 2.5))
                .count()
        };
        assert_eq!(tall(&all), tall(&plain_all), "no row tint");
        // The changed line requests a background in its text only.
        let red = red_of(&draw_marked(&plain_lines(&now), &marks));
        assert_eq!(red.into_iter().map(|(t, _)| t).collect::<Vec<_>>(), ["2"]);
        // The request line and a whole body: red text, no underline either.
        let ctx = egui::Context::default();
        let input = table::testing::input((600.0, 400.0), vec![]);
        let c = changes::Change::new(Some("GET /a"), Some("GET /b"));
        let mut output = ctx.run_ui(input, |ui| {
            let p = theme::palette_of(ui);
            marked_label(
                ui,
                RichText::new("GET /b").monospace(),
                &c,
                Some(std::slice::from_ref(&(5..6))),
                &p,
            );
        });
        output.textures_delta.clear();
        let segs = output
            .shapes
            .iter()
            .filter(|c| matches!(c.shape, egui::Shape::LineSegment { .. }))
            .count();
        assert_eq!(segs, 0);
    }

    #[test]
    fn hover_over_red_span_shows_original_and_now() {
        let marks = changes::header_marks(
            &[h("User-Agent", "Mozilla/5.0 device build/1")],
            &[h("User-Agent", "Mozilla/5.0 mine build/1")],
        );
        let lines = plain_lines(&["User-Agent: Mozilla/5.0 mine build/1"]);
        let red = red_of(&draw_marked(&lines, &marks));
        let (_, at) = red.first().expect("a red span").clone();
        let texts_of = |shapes: &[egui::Shape]| {
            let mut out = vec![];
            fn walk(s: &egui::Shape, out: &mut Vec<String>) {
                match s {
                    egui::Shape::Text(t) => out.push(t.galley.text().to_string()),
                    egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                    _ => {}
                }
            }
            shapes.iter().for_each(|s| walk(s, &mut out));
            out
        };
        let on = texts_of(&draw_marked_at(&lines, &marks, Some(at)).0);
        for want in [
            "Original:",
            "User-Agent: Mozilla/5.0 device build/1",
            "Now:",
        ] {
            assert!(on.iter().any(|t| t == want), "{want} in {on:?}");
        }
        let off = texts_of(&draw_marked_at(&lines, &marks, Some(egui::pos2(590.0, 390.0))).0);
        assert!(!off.iter().any(|t| t == "Original:"), "{off:?}");
    }

    #[test]
    fn body_line_change_is_highlighted() {
        let marks = changes::text_marks(&["{", "  \"a\": 1", "}"], &["{", "  \"a\": 2", "}", "x"])
            .expect("compared");
        assert_eq!(
            marks.lines.get(&1),
            Some(&changes::Change::new(
                Some("  \"a\": 1"),
                Some("  \"a\": 2")
            ))
        );
        assert_eq!(
            marks.lines.get(&3),
            Some(&changes::Change::new(None, Some("x")))
        );
        assert_eq!(marks.lines.len(), 2);
        assert!(marks.removed.is_empty());
        let gone = changes::text_marks(&["a", "b", "c"], &["a", "c"]).expect("compared");
        assert!(gone.lines.is_empty());
        assert_eq!(gone.removed, [(1, changes::Change::new(Some("b"), None))]);
        assert!(changes::text_marks(&["a"], &["a"]).is_some_and(|m| m.is_empty()));
    }

    #[test]
    fn hover_box_hides_when_pointer_leaves_highlight() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let mut v = edited_headers_view(&s);
        let (on, off) = hover_then_away(
            &mut v,
            "User-Agent: AndroidEmulator-test",
            egui::pos2(5.0, 5.0),
        );
        assert!(on.iter().any(|t| t == "Original:"), "{on:?}");
        assert!(!off.iter().any(|t| t == "Original:"), "{off:?}");
        assert!(!off.iter().any(|t| t == "User-Agent: device"), "{off:?}");
    }

    /// A body's facts for [`body_changes`]: `len` bytes, all of them
    /// shown.
    fn body_info(len: u64) -> BodyInfo {
        BodyInfo {
            len,
            truncated: false,
            encoding: None,
            sha256: None,
            decoded: None,
        }
    }

    /// A text body as [`body_changes`] reads it.
    fn text_body(text: &str) -> (BodyView, Vec<(String, Vec<Hit>)>) {
        let lines = text.split('\n').map(|l| (l.to_string(), vec![])).collect();
        (BodyView::Text(text.into()), lines)
    }

    fn side<'a>(b: &'a (BodyView, Vec<(String, Vec<Hit>)>), len: u64) -> BodySide<'a> {
        BodySide {
            view: &b.0,
            lines: &b.1,
            len,
        }
    }

    #[test]
    fn capped_original_says_so() {
        // A body over the edit cap can't have been edited: its original
        // isn't kept and nothing is marked.
        let big = aemu_core::MAX_EDIT_BODY as u64 + 1;
        let now = text_body("x");
        assert!(body_changes(false, None, Some(side(&now, big)), &body_info(big)).is_empty());
        // A changed body whose original wasn't kept says so, in the
        // Original slot, with the body as sent in the Now slot.
        let marks = body_changes(true, None, Some(side(&now, 1)), &body_info(1));
        let whole = marks.whole.as_ref().expect("the whole body");
        assert_eq!(whole.original, changes::Slot::Note(ORIGINAL_DROPPED.into()));
        assert_eq!(whole.now, changes::Slot::Text("x".into()));
        assert_eq!(marks.line(99), marks.line(0), "every line");
    }

    #[test]
    fn head_only_edit_on_large_body_marks_no_body_change() {
        // Remove HSTS, a header rule or a hand edit of the head: the body
        // went through as it came, so nothing in it is marked, kept
        // original or not.
        let big = aemu_core::MAX_EDIT_BODY as u64 * 2;
        let now = text_body("a\nb");
        let info = body_info(big);
        assert!(body_changes(false, None, Some(side(&now, big)), &info).is_empty());
        assert!(body_changes(false, None, None, &info).is_empty());
        let was = text_body("a\nB");
        assert!(
            body_changes(
                false,
                Some(side(&was, 3)),
                Some(side(&now, 3)),
                &body_info(3)
            )
            .is_empty()
        );
    }

    #[test]
    fn dropped_original_body_with_a_change_says_so() {
        let now = text_body("{\"a\": 2}");
        let marks = body_changes(true, None, Some(side(&now, 8)), &body_info(8));
        let c = marks.line(0).expect("marked");
        assert_eq!(c.original, changes::Slot::Note(ORIGINAL_DROPPED.into()));
        assert_eq!(c.now, changes::Slot::Text("{\"a\": 2}".into()));
        // Drawn in the hover: the note, then the body as sent.
        let texts = tip_texts(c);
        assert_eq!(
            texts,
            ["Original:", ORIGINAL_DROPPED, "Now:", "{\"a\": 2}"],
            "{texts:?}"
        );
        // Not read yet: its size, never "(removed)".
        let unread = body_changes(true, None, None, &body_info(8));
        assert_eq!(
            unread.whole.as_ref().map(|c| &c.now),
            Some(&changes::Slot::Note("8 bytes".into()))
        );
    }

    /// The texts [`change_tip`] draws for `c`.
    fn tip_texts(c: &changes::Change) -> Vec<String> {
        let ctx = egui::Context::default();
        let input = table::testing::input((800.0, 600.0), vec![]);
        let mut output = ctx.run_ui(input, |ui| change_tip(ui, c));
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn whole_body_hover_puts_each_value_in_its_slot() {
        // Binary on both sides: what each is, by its size.
        let bin = |len: u64| BodyView::Binary {
            mime: "application/octet-stream".into(),
            len,
            sha256: String::new(),
            hex: String::new(),
        };
        let (was, now) = ((bin(4), vec![]), (bin(6), vec![]));
        let marks = body_changes(
            true,
            Some(side(&was, 4)),
            Some(side(&now, 6)),
            &body_info(6),
        );
        let c = marks.whole.as_ref().expect("the whole body");
        assert_eq!(c.original, changes::Slot::Note("Binary, 4 bytes".into()));
        assert_eq!(c.now, changes::Slot::Note("Binary, 6 bytes".into()));
        let texts = tip_texts(c);
        assert_eq!(
            texts,
            ["Original:", "Binary, 4 bytes", "Now:", "Binary, 6 bytes"]
        );
        // Text that became binary: the text, then what the body is now.
        let text = text_body("hello");
        let marks = body_changes(
            true,
            Some(side(&text, 5)),
            Some(side(&now, 6)),
            &body_info(6),
        );
        let c = marks.whole.as_ref().expect("the whole body");
        assert_eq!(c.original, changes::Slot::Text("hello".into()));
        assert_eq!(c.now, changes::Slot::Note("Binary, 6 bytes".into()));
        // Too different to compare line by line: the note, then the body.
        let many: String = (0..aemu_core::MAX_DIFF_LINES + 1)
            .map(|i| format!("{i}\n"))
            .collect();
        let (a, b) = (text_body(&many), text_body("short"));
        let marks = body_changes(true, Some(side(&a, 9)), Some(side(&b, 5)), &body_info(5));
        let c = marks.whole.as_ref().expect("the whole body");
        assert_eq!(
            c.original,
            changes::Slot::Note(changes::TOO_DIFFERENT.into())
        );
        assert_eq!(c.now, changes::Slot::Text("short".into()));
        // "(removed)" only when the body is empty now.
        let empty = text_body("");
        let marks = body_changes(
            true,
            Some(side(&was, 4)),
            Some(side(&empty, 0)),
            &body_info(0),
        );
        let tip = tip_texts(marks.line(0).expect("marked"));
        assert_eq!(tip, ["Original:", "Binary, 4 bytes", "Now:", "(removed)"]);
    }

    #[test]
    fn proxy_normalisation_is_not_shown_as_an_edit() {
        let original = [
            h("Host", "a.test"),
            h("Connection", "Keep-Alive"),
            h("Keep-Alive", "timeout=5"),
            h("Proxy-Connection", "keep-alive"),
            h("TE", "trailers"),
            h("Transfer-Encoding", "chunked"),
            h("Upgrade", "h2c"),
            h("Trailer", "x-checksum"),
            h("User-Agent", "device"),
        ];
        // Only framing differs: nothing is marked.
        let framed = [
            h("host", "a.test"),
            h("User-Agent", "device"),
            h("content-length", "12"),
        ];
        assert!(changes::header_marks(&original, &framed).is_empty());
        // A real edit next to it: only that header.
        let edited = [
            h("host", "a.test"),
            h("User-Agent", "mine"),
            h("content-length", "12"),
        ];
        let marks = changes::header_marks(&original, &edited);
        assert_eq!(marks.lines.keys().copied().collect::<Vec<_>>(), [1]);
        assert!(marks.removed.is_empty(), "{marks:?}");
    }

    #[test]
    fn split_cookie_join_is_not_an_edit() {
        let split = [h("cookie", "a=1"), h("x", "y"), h("cookie", "b=2")];
        let joined = [h("cookie", "a=1; b=2"), h("x", "y")];
        assert!(changes::header_marks(&split, &joined).is_empty());
        assert!(changes::header_marks(&joined, &split).is_empty());
        // A changed crumb is one change of the joined cookie.
        let marks = changes::header_marks(&split, &[h("cookie", "a=1; b=3"), h("x", "y")]);
        assert_eq!(
            marks.lines.get(&0),
            Some(&changes::Change::new(
                Some("cookie: a=1; b=2"),
                Some("cookie: a=1; b=3")
            ))
        );
        assert_eq!(marks.lines.len(), 1);
        assert!(marks.removed.is_empty());
    }

    #[test]
    fn non_utf8_unchanged_value_is_not_marked() {
        // The original head keeps an invalid byte as U+FFFD; the wire
        // version has the byte itself.
        let wire = Header {
            name: "X-Raw".into(),
            value: b"a\xffb".to_vec(),
        };
        let kept = Header {
            name: "X-Raw".into(),
            value: String::from_utf8_lossy(&wire.value).as_bytes().to_vec(),
        };
        let (kept_one, wire_one) = (std::slice::from_ref(&kept), std::slice::from_ref(&wire));
        assert!(changes::header_marks(kept_one, wire_one).is_empty());
        assert!(changes::header_marks(wire_one, wire_one).is_empty());
        let other = Header {
            name: "X-Raw".into(),
            value: b"a\xfec".to_vec(),
        };
        assert_eq!(changes::header_marks(&[kept], &[other]).lines.len(), 1);
    }

    #[test]
    fn hover_values_are_sanitized_and_capped() {
        let long = format!("a\u{1b}[31m\u{202e}b{}", "x".repeat(5000));
        let c = changes::capped(&long);
        assert!(!c.contains('\u{1b}') && !c.contains('\u{202e}'), "{c}");
        assert!(c.ends_with("… (cut)"));
        assert!(c.len() <= changes::HOVER_CAP + "… (cut)".len());
        let ch = changes::Change::new(Some(&long), Some("ok\nnext"));
        assert!(ch.original.text().is_some_and(|o| o.ends_with("… (cut)")));
        assert!(ch.now.text().is_some_and(|n| !n.contains('\n')));
        // Multi-byte characters are never split.
        let wide = "é".repeat(3000);
        assert!(changes::capped(&wide).ends_with("… (cut)"));
    }

    /// A flow whose request (`hand`: in Intercept, else by a rule) changed
    /// `User-Agent: device` to `User-Agent: mine`, with a response.
    fn request_edited(s: &FlowStore, host: &str, hand: bool) -> FlowId {
        let id = begin(s, host, vec![h("User-Agent", "device")]);
        s.edit_request(
            id,
            &aemu_core::RequestHead {
                method: "GET".into(),
                target: "/x?q=1".into(),
                headers: vec![h("User-Agent", "mine")],
            },
            aemu_core::EditMark { rules: !hand, hand },
            Some(aemu_core::Original {
                head: "GET /x?q=1 HTTP/1.1\r\nUser-Agent: device\r\n".into(),
                body: None,
                body_changed: false,
            }),
            &[],
        );
        s.respond(id, 200, vec![h("Content-Type", "text/plain")]);
        id
    }

    /// Picks the `row`-th flow shown and draws the tab once.
    fn pick_row(v: &mut TrafficView, row: usize) {
        let shown = v.visible("d");
        v.click_row(&shown, row, Modifiers::NONE);
        drawn(v);
    }

    /// A highlighter of one yellow word, `needle`.
    fn needle() -> Arc<aemu_core::Highlighter> {
        let w = aemu_core::HighlightWord {
            pattern: "needle".into(),
            regex: false,
            match_case: true,
            color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Yellow),
            on: true,
            session_only: false,
        };
        Arc::new(aemu_core::Highlighter::compile(&[w], 1).0)
    }

    /// Each text drawn in a pass with its sections: (text, background,
    /// colour).
    type Sections = Vec<(String, Vec<(String, egui::Color32, egui::Color32)>)>;

    fn sections(v: &mut TrafficView) -> Sections {
        fn walk(shape: &egui::Shape, out: &mut Sections) {
            match shape {
                egui::Shape::Text(t) => {
                    let job = &t.galley.job;
                    let parts = job
                        .sections
                        .iter()
                        .map(|s| {
                            let text = job
                                .text
                                .get(s.byte_range.start.0..s.byte_range.end.0)
                                .unwrap_or("");
                            (text.to_string(), s.format.background, s.format.color)
                        })
                        .collect();
                    out.push((job.text.clone(), parts));
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        let mut out = vec![];
        for _ in 0..3 {
            out.clear();
            let mut cmds = vec![];
            let input = table::testing::input((1400.0, 1200.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", DeviceKind::Research, &mut None, &mut cmds)
            });
            output.textures_delta.clear();
            for c in &output.shapes {
                walk(&c.shape, &mut out);
            }
        }
        out
    }

    /// The parts of drawn texts painted with the word's yellow, by text.
    fn yellow(drawn: &Sections) -> Vec<(String, String)> {
        let bg = crate::panels::marks::background(aemu_core::HighlightColor::Preset(
            aemu_core::PresetColor::Yellow,
        ));
        drawn
            .iter()
            .flat_map(|(text, parts)| {
                parts
                    .iter()
                    .filter(|(_, b, _)| *b == bg)
                    .map(|(p, ..)| (text.clone(), p.clone()))
            })
            .collect()
    }

    #[test]
    fn path_cell_marks_the_path_never_its_glyphs() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: "a.test".into(),
                path: "/x".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Repeater,
            },
            vec![],
        );
        s.respond(id, 200, vec![]);
        s.finish(id, FlowState::Complete);
        let mut v = view(&s, 1);
        v.set_highlighter(&crate::panels::app_report::tests::highlighter(&["↻", "x"]));
        let marked: Vec<String> = yellow(&sections(&mut v))
            .into_iter()
            .filter(|(t, _)| t == "↻ /x")
            .map(|(_, m)| m)
            .collect();
        assert_eq!(marked, ["x"]);
    }

    #[test]
    fn raw_first_line_protocol_is_never_highlighted() {
        // `HTTP/1.1` on the Raw view's first line is our reconstruction:
        // only the method and path (request) or status (response) are the
        // traffic's.
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "a.test", vec![]);
        s.respond(id, 200, vec![]);
        s.finish(id, FlowState::Complete);
        let mut v = view(&s, 1);
        v.set_highlighter(&crate::panels::app_report::tests::highlighter(&[
            "http", "1.1", "get", "q=1", "200",
        ]));
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.inspector.tab = InspectTab::Raw;
        for (side, line, want) in [
            (Side::Request, "GET /x?q=1 HTTP/1.1", vec!["GET", "q=1"]),
            (Side::Response, "HTTP/1.1 200", vec!["200"]),
        ] {
            v.inspector.pick_side(side);
            let drawn = sections(&mut v);
            assert!(drawn.iter().any(|(t, _)| t == line), "{drawn:?}");
            let marked: Vec<String> = yellow(&drawn)
                .into_iter()
                .filter(|(t, _)| t == line)
                .map(|(_, m)| m)
                .collect();
            assert_eq!(marked, want, "{side:?}");
        }
    }

    #[test]
    fn raw_view_never_marks_its_own_placeholders() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let hl = crate::panels::app_report::tests::highlighter(&["response", "binary", "body"]);
        // No response: the Raw view's first line is ours.
        let none = begin(&s, "a.test", vec![]);
        s.finish(none, FlowState::Error("reset".into()));
        // A binary body: the Raw view says so in its own words.
        let bin = begin(&s, "b.test", vec![]);
        s.respond(
            bin,
            200,
            vec![h("Content-Type", "application/octet-stream")],
        );
        let mut sink = s.body_sink(bin, Side::Response);
        sink.write(&[0, 1, 2, 3, 0xff, 0xfe]);
        sink.close();
        s.finish(bin, FlowState::Complete);
        let mut v = view(&s, 1);
        v.set_highlighter(&hl);
        for row in 0..2 {
            let shown = v.visible("d");
            v.click_row(&shown, row, Modifiers::NONE);
            v.inspector.pick_side(Side::Response);
            v.inspector.tab = InspectTab::Body;
            sections(&mut v);
            v.inspector.tab = InspectTab::Raw;
            let drawn = sections(&mut v);
            assert!(
                drawn
                    .iter()
                    .any(|(t, _)| t == "HTTP/1.1 (no response)" || t.ends_with("of binary body]")),
                "{drawn:?}"
            );
            let marked = yellow(&drawn);
            assert!(marked.is_empty(), "{marked:?}");
        }
    }

    #[test]
    fn headers_and_body_lines_marked() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "needle.test", vec![h("X-Find", "a needle here")]);
        s.respond(id, 200, vec![h("Content-Type", "text/plain")]);
        let mut sink = s.body_sink(id, Side::Response);
        sink.write(b"first line\nhay needle hay\n");
        sink.close();
        s.finish(id, FlowState::Complete);
        let mut v = view(&s, 1);
        v.set_highlighter(&needle());
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        // The request line over every tab (the URL).
        v.inspector.tab = InspectTab::Overview;
        let marked = yellow(&sections(&mut v));
        assert!(
            marked
                .iter()
                .any(|(t, m)| t.starts_with("GET https://needle.test") && m == "needle"),
            "{marked:?}"
        );
        v.inspector.tab = InspectTab::Headers;
        v.inspector.pick_side(Side::Request);
        let marked = yellow(&sections(&mut v));
        assert!(
            marked
                .iter()
                .any(|(t, m)| t == "X-Find: a needle here" && m == "needle"),
            "{marked:?}"
        );
        v.inspector.tab = InspectTab::Body;
        v.inspector.pick_side(Side::Response);
        let marked = yellow(&sections(&mut v));
        assert!(
            marked
                .iter()
                .any(|(t, m)| t == "hay needle hay" && m == "needle"),
            "{marked:?}"
        );
        assert!(!marked.iter().any(|(t, _)| t == "first line"));
        v.inspector.tab = InspectTab::Raw;
        let marked = yellow(&sections(&mut v));
        assert!(
            marked
                .iter()
                .any(|(t, m)| t == "hay needle hay" && m == "needle"),
            "{marked:?}"
        );
    }

    #[test]
    fn body_line_job_keeps_syntax_outside_marks() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let id = begin(&s, "a.test", vec![]);
        s.respond(id, 200, vec![h("Content-Type", "application/json")]);
        let mut sink = s.body_sink(id, Side::Response);
        sink.write(br#"{"key":"needle","n":12}"#);
        sink.close();
        s.finish(id, FlowState::Complete);
        let mut v = view(&s, 1);
        v.set_highlighter(&needle());
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.inspector.tab = InspectTab::Body;
        v.inspector.pick_side(Side::Response);
        let drawn = sections(&mut v);
        let marked = yellow(&drawn);
        assert!(marked.iter().any(|(_, m)| m == "needle"), "{drawn:?}");
        // The line with the match keeps its syntax colours elsewhere: the
        // key and the number aren't drawn in one plain colour.
        let (_, parts) = drawn
            .iter()
            .find(|(t, _)| t.contains("needle") && t.contains("key"))
            .expect("the key line");
        let colours: std::collections::HashSet<_> = parts
            .iter()
            .filter(|(_, bg, _)| *bg == egui::Color32::TRANSPARENT)
            .map(|(.., c)| *c)
            .collect();
        assert!(colours.len() >= 2, "{parts:?}");
    }

    #[test]
    fn a_request_edit_is_highlighted_where_the_inspector_opens() {
        // The user edits a held request's header in Intercept and forwards
        // it, then picks the row and the Headers tab: the edited side is
        // the one shown, with its highlight.
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        request_edited(&s, "a.test", true);
        let mut v = view(&s, 1);
        assert_eq!(v.inspector.side, Side::Response);
        let shown = v.visible("d");
        v.click_row(&shown, 0, Modifiers::NONE);
        v.inspector.tab = InspectTab::Headers;
        let (on, _) = hover_then_away(&mut v, "User-Agent: mine", egui::pos2(5.0, 5.0));
        assert!(on.iter().any(|t| t == "User-Agent: device"), "{on:?}");
        assert_eq!(v.inspector.side, Side::Request);
    }

    #[test]
    fn rule_edit_does_not_switch_the_side() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        request_edited(&s, "a.test", false);
        let mut v = view(&s, 1);
        pick_row(&mut v, 0);
        assert_eq!(
            v.inspector.side,
            Side::Response,
            "a rule edit leaves the side"
        );
    }

    #[test]
    fn hand_edit_switch_is_not_saved_and_reverts_on_next_flow() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        request_edited(&s, "a.test", true);
        let plain = begin(&s, "b.test", vec![h("Accept", "*/*")]);
        s.respond(plain, 200, vec![h("Content-Type", "text/plain")]);
        let mut v = view(&s, 1);
        pick_row(&mut v, 0);
        assert_eq!(v.inspector.side, Side::Request, "shown for the edited flow");
        // Never saved: the device keeps the user's side.
        assert_eq!(v.ui_state().inspector_side.as_deref(), Some("Response"));
        // The next flow opens on the user's side again.
        pick_row(&mut v, 1);
        assert_eq!(v.inspector.side, Side::Response);
        assert_eq!(v.ui_state().inspector_side.as_deref(), Some("Response"));
    }

    #[test]
    fn user_pick_on_edited_flow_wins() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        request_edited(&s, "a.test", true);
        let plain = begin(&s, "b.test", vec![h("Accept", "*/*")]);
        s.respond(plain, 200, vec![h("Content-Type", "text/plain")]);
        let mut v = view(&s, 1);
        pick_row(&mut v, 0);
        v.inspector.tab = InspectTab::Headers;
        assert_eq!(v.inspector.side, Side::Request);
        // The user picks Response on the edited flow: theirs, kept, saved.
        click(&mut v, "Response");
        assert_eq!(v.inspector.side, Side::Response);
        drawn(&mut v);
        assert_eq!(v.inspector.side, Side::Response, "not switched back");
        pick_row(&mut v, 1);
        assert_eq!(v.inspector.side, Side::Response);
        // Picking Request there makes Request theirs for the next flows.
        pick_row(&mut v, 0);
        click(&mut v, "Request");
        pick_row(&mut v, 1);
        assert_eq!(v.inspector.side, Side::Request);
        assert_eq!(v.ui_state().inspector_side.as_deref(), Some("Request"));
    }

    #[test]
    fn request_line_change_is_marked() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        // Only a header changed: the request line isn't marked.
        let id = edited(&s);
        assert_eq!(request_change(&s.detail(id).expect("flow")), None);
        // The method and path changed by hand.
        let head = aemu_core::RequestHead {
            method: "POST".into(),
            target: "/y".into(),
            headers: vec![h("User-Agent", "mine")],
        };
        s.edit_request(
            id,
            &head,
            aemu_core::EditMark {
                rules: false,
                hand: true,
            },
            None,
            &[],
        );
        let d = s.detail(id).expect("flow");
        let (c, spans) = request_change(&d).expect("marked");
        assert_eq!(c.original.text(), Some("GET /x?q=1"));
        assert_eq!(c.now.text(), Some("POST /y"));
        // Only the method and the changed path are red in the line shown.
        let line = request_line(&d.summary);
        let red: Vec<&str> = spans.iter().map(|r| &line[r.clone()]).collect();
        assert_eq!(red, ["POST", "y"], "{line}");
    }
}
