//! HAR 1.2 export of recorded flows.
//!
//! Written as a stream: the envelope and each entry's fields go out through
//! `serde_json` (every string escaped), bodies are read from the store in
//! pages and never held whole. A body that is UTF-8 (and has no NUL) is
//! written as text, any other as base64 with `"encoding": "base64"`; a body
//! cut when it was recorded says `"_truncated": true`. Custom fields:
//! `_device`, `_package` (an inferred label, `unknown` when not known),
//! `_state`, `_origin` (`device`, `repeater` or `intruder`), `_edited`
//! (`true` when either side was changed before it went on; the entry is
//! what went on the wire, never the original), `_headersTruncated`. A
//! WebSocket flow has `_webSocketMessages` as browsers write it (`type`
//! `send` or `receive`, `time` in seconds since 1970, `opcode`, `data`:
//! text as text, other payloads in base64), each with `_truncated` when
//! only its first 64 KiB were kept, and `_webSocketMessagesNotKept` when
//! messages were only counted. In Redact mode a message the rules flag, or
//! one that isn't text (which can't be checked), is left out with a note
//! and `"_omitted": true`. The whole file is capped at 4 GiB.

use std::io::{self, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

use crate::credentials::{CredentialMode, MAX_PARAMS, Redactor, is_compressed, overlap_tail};
use crate::flow::{BodyForm, BodyInfo, FlowDetail, FlowId, FlowState, Header, Protocol, Side};
use crate::store::FlowStore;
use crate::ws::{MAX_WS_MESSAGES, WsDir, WsMessage};

/// The largest HAR file written.
pub const MAX_HAR_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("the export would be larger than 4 GiB")]
    TooLarge,
    #[error("couldn't write the file: {0}")]
    Io(String),
}

/// Writes the flows `ids` (in that order; ids no longer in the store are
/// left out) as HAR 1.2. In Redact mode the `Authorization`,
/// `Proxy-Authorization`, `Cookie` and `Set-Cookie` values become
/// `[redacted]`, and bodies that can't be checked are left out; the secret
/// rules aren't applied (see [`write_har_checked`], which the app uses).
pub fn write_har(
    store: &FlowStore,
    ids: &[FlowId],
    mode: CredentialMode,
    out: &mut dyn Write,
) -> Result<(), ExportError> {
    write_har_checked(store, ids, mode, &|_| false, out)
}

/// [`write_har`], where Redact mode also masks what `is_secret` flags
/// (for example `aemu_core::has_secret`): any other header value, a path
/// segment or query value (`[redacted]`; a flagged query or cookie name
/// masks the whole pair), and a body, which is left out with a note
/// (`[body omitted: contains credentials]`, `"_omitted": true`). In Redact
/// mode a body goes out only when its text could be checked: a compressed
/// body without a decoded copy, or one that isn't text, is left out with
/// `[body omitted: could not be checked for credentials]` (this applies to
/// [`write_har`] too).
pub fn write_har_checked(
    store: &FlowStore,
    ids: &[FlowId],
    mode: CredentialMode,
    is_secret: &dyn Fn(&str) -> bool,
    out: &mut dyn Write,
) -> Result<(), ExportError> {
    write_capped(store, ids, mode, is_secret, out, MAX_HAR_BYTES)
}

pub(crate) fn write_capped(
    store: &FlowStore,
    ids: &[FlowId],
    mode: CredentialMode,
    is_secret: &dyn Fn(&str) -> bool,
    out: &mut dyn Write,
    cap: u64,
) -> Result<(), ExportError> {
    // Bytes still queued for the spill writer must be on disk first.
    store.sync();
    let r = Redactor { mode, is_secret };
    let mut w = Capped {
        out,
        left: cap,
        over: false,
    };
    let result = write_log(store, ids, &r, &mut w);
    match result {
        Ok(()) => Ok(()),
        Err(_) if w.over => Err(ExportError::TooLarge),
        Err(e) => Err(ExportError::Io(e.to_string())),
    }
}

/// A writer that refuses to go past `left` bytes.
struct Capped<'a> {
    out: &'a mut dyn Write,
    left: u64,
    over: bool,
}

impl Write for Capped<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.left {
            self.over = true;
            return Err(io::Error::other("the export cap is reached"));
        }
        let n = self.out.write(buf)?;
        self.left -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Writes a JSON object field by field (commas handled).
struct Obj<'w> {
    w: &'w mut dyn Write,
    first: bool,
}

impl<'w> Obj<'w> {
    fn open(w: &'w mut dyn Write) -> io::Result<Obj<'w>> {
        w.write_all(b"{")?;
        Ok(Obj { w, first: true })
    }

    fn key(&mut self, key: &str) -> io::Result<()> {
        if !self.first {
            self.w.write_all(b",")?;
        }
        self.first = false;
        serde_json::to_writer(&mut *self.w, key)?;
        self.w.write_all(b":")
    }

    fn field(&mut self, key: &str, value: &Value) -> io::Result<()> {
        self.key(key)?;
        serde_json::to_writer(&mut *self.w, value)?;
        Ok(())
    }

    fn close(self) -> io::Result<()> {
        self.w.write_all(b"}")
    }
}

fn write_log(
    store: &FlowStore,
    ids: &[FlowId],
    r: &Redactor<'_>,
    w: &mut dyn Write,
) -> io::Result<()> {
    let mut root = Obj::open(w)?;
    root.key("log")?;
    let mut log = Obj::open(&mut *root.w)?;
    log.field("version", &json!("1.2"))?;
    log.field(
        "creator",
        &json!({"name": "AndroidEmulator", "version": aemu_platform::app_version()}),
    )?;
    log.key("entries")?;
    log.w.write_all(b"[")?;
    let mut first = true;
    for &id in ids {
        // Gone since it was chosen (dropped or cleared): left out.
        let Some(d) = store.detail(id) else {
            continue;
        };
        if !first {
            log.w.write_all(b",")?;
        }
        first = false;
        write_entry(store, &d, r, &mut *log.w)?;
    }
    log.w.write_all(b"]")?;
    log.close()?;
    root.close()?;
    w.flush()
}

fn http_version(p: Option<Protocol>) -> &'static str {
    match p {
        Some(Protocol::Http1) => "HTTP/1.1",
        Some(Protocol::Http2) => "HTTP/2",
        None => "",
    }
}

fn state_label(s: &FlowState) -> &'static str {
    match s {
        FlowState::Pending => "pending",
        FlowState::Complete => "complete",
        FlowState::Error(_) => "error",
        FlowState::TlsRejected => "tls-rejected",
    }
}

fn header_text(headers: &[Header], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned())
}

fn headers_json(headers: &[Header], r: &Redactor<'_>) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|h| json!({"name": h.name, "value": r.header_value(h)}))
            .collect(),
    )
}

/// `name=value` pairs of the `Cookie` headers (request) or the first pair
/// of each `Set-Cookie` header (response); values masked in Redact mode.
fn cookies_json(headers: &[Header], name: &str, all_pairs: bool, r: &Redactor<'_>) -> Value {
    let mut out = Vec::new();
    for h in headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name)) {
        let text = String::from_utf8_lossy(&h.value);
        let pairs = text.split(';').take(if all_pairs { usize::MAX } else { 1 });
        for pair in pairs {
            let pair = pair.trim();
            if pair.is_empty() || out.len() >= MAX_PARAMS {
                continue;
            }
            let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
            let (n, v) = r.cookie(n, v);
            out.push(json!({"name": n, "value": v}));
        }
    }
    Value::Array(out)
}

fn write_entry(
    store: &FlowStore,
    d: &FlowDetail,
    r: &Redactor<'_>,
    w: &mut dyn Write,
) -> io::Result<()> {
    let s = &d.summary;
    let started = s
        .started
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
    let time = s.duration_ms.unwrap_or(0);
    let version = http_version(s.protocol);
    let mut e = Obj::open(w)?;
    e.field("startedDateTime", &json!(started))?;
    e.field("time", &json!(time))?;

    e.key("request")?;
    let mut req = Obj::open(&mut *e.w)?;
    req.field("method", &json!(s.method))?;
    req.field("url", &json!(r.url(s)))?;
    req.field("httpVersion", &json!(version))?;
    req.field("cookies", &cookies_json(&d.req_headers, "cookie", true, r))?;
    req.field("headers", &headers_json(&d.req_headers, r))?;
    let query: Vec<Value> = r
        .query(s)
        .into_iter()
        .map(|(n, v)| json!({"name": n, "value": v}))
        .collect();
    req.field("queryString", &Value::Array(query))?;
    if s.req_size > 0 || d.req_body.len > 0 {
        req.key("postData")?;
        let mime = header_text(&d.req_headers, "content-type").unwrap_or_default();
        write_body(
            store,
            s.id,
            Side::Request,
            &d.req_body,
            &mime,
            false,
            r,
            &mut *req.w,
        )?;
    }
    req.field("headersSize", &json!(-1))?;
    req.field("bodySize", &json!(s.req_size))?;
    req.close()?;

    e.key("response")?;
    let mut res = Obj::open(&mut *e.w)?;
    let status = s.status.unwrap_or(0);
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|c| c.canonical_reason())
        .unwrap_or("");
    res.field("status", &json!(status))?;
    res.field("statusText", &json!(reason))?;
    res.field("httpVersion", &json!(version))?;
    res.field(
        "cookies",
        &cookies_json(&d.res_headers, "set-cookie", false, r),
    )?;
    res.field("headers", &headers_json(&d.res_headers, r))?;
    res.key("content")?;
    let mime = s.content_type.clone().unwrap_or_default();
    write_body(
        store,
        s.id,
        Side::Response,
        &d.res_body,
        &mime,
        true,
        r,
        &mut *res.w,
    )?;
    let location = d
        .res_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("location"))
        .map(|h| r.header_value(h))
        .unwrap_or_default();
    res.field("redirectURL", &json!(location))?;
    res.field("headersSize", &json!(-1))?;
    res.field("bodySize", &json!(s.res_size))?;
    res.close()?;

    e.field("cache", &json!({}))?;
    e.field(
        "timings",
        &json!({"blocked": -1, "dns": -1, "connect": -1, "ssl": -1,
                "send": 0, "wait": time, "receive": 0}),
    )?;
    e.field("connection", &json!(s.conn.to_string()))?;
    e.field("_device", &json!(s.device))?;
    e.field("_package", &json!(s.package_label()))?;
    e.field("_state", &json!(state_label(&s.state)))?;
    e.field("_origin", &json!(s.origin.label()))?;
    e.field(
        "_edited",
        &json!(s.req_edit.is_edited() || s.res_edit.is_edited()),
    )?;
    if d.headers_truncated {
        e.field("_headersTruncated", &json!(true))?;
    }
    let ws = store.ws_page(s.id, 0, MAX_WS_MESSAGES);
    if ws.total > 0 {
        e.key("_webSocketMessages")?;
        e.w.write_all(b"[")?;
        for (i, m) in ws.messages.iter().enumerate() {
            if i > 0 {
                e.w.write_all(b",")?;
            }
            serde_json::to_writer(&mut *e.w, &ws_message_json(m, r))?;
        }
        e.w.write_all(b"]")?;
        if ws.dropped > 0 {
            e.field("_webSocketMessagesNotKept", &json!(ws.dropped))?;
        }
    }
    e.close()
}

/// What a WebSocket message left out in Redact mode says.
const MESSAGE_OMITTED: &str = "[message omitted: contains credentials]";
const MESSAGE_UNCHECKED: &str = "[message omitted: could not be checked for credentials]";

/// How a message's data goes out: `None` as base64, `Some(Ok)` as text,
/// `Some(Err(note))` left out (Redact mode).
fn ws_message_text(m: &WsMessage, r: &Redactor<'_>) -> Option<Result<String, &'static str>> {
    let text = if m.kind.is_text() {
        // A text message cut at 64 KiB may end inside a character.
        Some(String::from_utf8_lossy(&m.data).into_owned())
    } else {
        None
    };
    if !r.redacting() {
        return text.map(Ok);
    }
    match text {
        Some(t) if r.hides_body(&t) => Some(Err(MESSAGE_OMITTED)),
        Some(t) => Some(Ok(t)),
        None if m.data.is_empty() => Some(Ok(String::new())),
        None => Some(Err(MESSAGE_UNCHECKED)),
    }
}

fn ws_message_json(m: &WsMessage, r: &Redactor<'_>) -> Value {
    let time = (m.at.unix_timestamp_nanos() as f64) / 1e9;
    let kind = match m.dir {
        WsDir::ToServer => "send",
        WsDir::ToClient => "receive",
    };
    let mut o = serde_json::Map::new();
    o.insert("type".into(), json!(kind));
    o.insert("time".into(), json!(time));
    o.insert("opcode".into(), json!(m.kind.opcode()));
    match ws_message_text(m, r) {
        Some(Ok(text)) => {
            o.insert("data".into(), json!(text));
        }
        Some(Err(note)) => {
            o.insert("data".into(), json!(note));
            o.insert("_omitted".into(), json!(true));
        }
        None => {
            o.insert("data".into(), json!(STANDARD.encode(&m.data)));
        }
    }
    if let crate::ws::WsKind::Close(Some(code)) = m.kind {
        o.insert("_closeCode".into(), json!(code));
    }
    if m.is_cut() {
        o.insert("_truncated".into(), json!(true));
    }
    Value::Object(o)
}

/// Bytes read from a stored body at once (a multiple of 3, so base64
/// pieces join without padding).
const PAGE: usize = 768 * 1024;

/// Where one body's bytes come from.
struct Source<'a> {
    store: &'a FlowStore,
    id: FlowId,
    side: Side,
    form: BodyForm,
    len: u64,
}

impl Source<'_> {
    /// Calls `each` with every page in order; `false` when a page couldn't
    /// be read (the rest is missing).
    fn pages(&self, mut each: impl FnMut(&[u8], bool) -> io::Result<()>) -> io::Result<bool> {
        let mut offset = 0u64;
        while offset < self.len {
            let want = usize::try_from(self.len - offset).map_or(PAGE, |left| left.min(PAGE));
            let Some(page) = self.store.body(self.id, self.side, self.form, offset, want) else {
                return Ok(false);
            };
            if page.is_empty() {
                return Ok(false);
            }
            offset += page.len() as u64;
            each(&page, offset >= self.len)?;
        }
        Ok(true)
    }
}

/// Appends `page` to the bytes held back from the last page and returns
/// the text that is complete; an incomplete character at the end is held
/// back again unless `last`. `false`: the bytes aren't UTF-8.
fn next_text(carry: &mut Vec<u8>, page: &[u8], last: bool) -> (String, bool) {
    let mut buf = std::mem::take(carry);
    buf.extend_from_slice(page);
    match String::from_utf8(buf) {
        Ok(text) => (text, true),
        Err(e) => {
            let err = e.utf8_error();
            let mut bytes = e.into_bytes();
            if err.error_len().is_none() && !last {
                *carry = bytes.split_off(err.valid_up_to());
                let text = String::from_utf8(bytes).unwrap_or_default();
                (text, true)
            } else {
                (String::from_utf8_lossy(&bytes).into_owned(), false)
            }
        }
    }
}

/// What a first read of a body found.
struct Scan {
    text: bool,
    secret: bool,
    readable: bool,
}

fn scan(src: &Source<'_>, r: &Redactor<'_>) -> Scan {
    let mut carry = Vec::new();
    let mut tail = String::new();
    let mut text = true;
    let mut secret = false;
    let readable = src
        .pages(|page, last| {
            if page.contains(&0) {
                text = false;
            }
            let (piece, ok) = next_text(&mut carry, page, last);
            text &= ok;
            if r.redacting() && !secret {
                let joined = format!("{tail}{piece}");
                secret = r.hides_body(&joined);
                tail = overlap_tail(&joined).to_owned();
            }
            Ok(())
        })
        // The callback never fails; a failure would mean "can't be read".
        .unwrap_or(false);
    Scan {
        text: text && carry.is_empty(),
        secret,
        readable,
    }
}

/// How a body goes out.
enum Plan {
    /// Nothing stored.
    Empty,
    /// A page couldn't be read: no text, marked cut.
    Unreadable,
    Text,
    Base64,
    /// Left out in Redact mode, with this note.
    Omit(&'static str),
}

/// Where a body's bytes come from: the decoded copy when there is one
/// (that is what HAR means by text), else the raw bytes; and whether they
/// were cut.
fn source<'a>(store: &'a FlowStore, id: FlowId, side: Side, info: &BodyInfo) -> (Source<'a>, bool) {
    let (form, len, truncated) = match info.decoded {
        Some((len, cut)) => (BodyForm::Decoded, len, cut),
        None => (BodyForm::Raw, info.len, info.truncated),
    };
    let src = Source {
        store,
        id,
        side,
        form,
        len,
    };
    (src, truncated)
}

/// Decides how a body goes out. In Redact mode a body goes out only when
/// its text was checked: one stored compressed without a decoded copy, or
/// one that isn't text, is left out as unchecked; one the rules flag is
/// left out as holding credentials.
fn plan(src: &Source<'_>, info: &BodyInfo, r: &Redactor<'_>) -> Plan {
    if src.len == 0 {
        return Plan::Empty;
    }
    if r.redacting() && src.form == BodyForm::Raw && is_compressed(info) {
        return Plan::Omit(UNCHECKED);
    }
    let found = scan(src, r);
    if !found.readable {
        Plan::Unreadable
    } else if found.secret {
        Plan::Omit(OMITTED)
    } else if !found.text && r.redacting() {
        Plan::Omit(UNCHECKED)
    } else if !found.text {
        Plan::Base64
    } else {
        Plan::Text
    }
}

/// Writes one body object: HAR `content` (`response`, with `size`) or
/// `postData`.
#[allow(clippy::too_many_arguments)]
fn write_body(
    store: &FlowStore,
    id: FlowId,
    side: Side,
    info: &BodyInfo,
    mime: &str,
    response: bool,
    r: &Redactor<'_>,
    w: &mut dyn Write,
) -> io::Result<()> {
    let (src, truncated) = source(store, id, side, info);
    let mut o = Obj::open(w)?;
    if response {
        o.field("size", &json!(src.len))?;
    }
    o.field("mimeType", &json!(mime))?;
    if src.form == BodyForm::Raw
        && is_compressed(info)
        && let Some(enc) = info.encoding.as_deref()
    {
        o.field("_contentEncoding", &json!(enc))?;
    }
    let mut complete = true;
    match plan(&src, info, r) {
        Plan::Empty => {}
        Plan::Unreadable => complete = false,
        Plan::Omit(note) => {
            o.field("text", &json!(note))?;
            o.field("_omitted", &json!(true))?;
        }
        Plan::Text => {
            o.key("text")?;
            o.w.write_all(b"\"")?;
            complete = write_text(&src, &mut *o.w)?;
            o.w.write_all(b"\"")?;
        }
        Plan::Base64 => {
            o.key("text")?;
            o.w.write_all(b"\"")?;
            complete = write_base64(&src, &mut *o.w)?;
            o.w.write_all(b"\"")?;
            o.field("encoding", &json!("base64"))?;
        }
    }
    if truncated || !complete {
        o.field("_truncated", &json!(true))?;
    }
    o.close()
}

/// What a body left out in Redact mode says.
const OMITTED: &str = "[body omitted: contains credentials]";
/// What a body says that Redact mode can't check (compressed without a
/// decoded copy, or not text).
const UNCHECKED: &str = "[body omitted: could not be checked for credentials]";

/// What exporting flows without credentials would change: `found`, a
/// header, URL part or body the rules flag (masked or left out);
/// `unchecked`, a body that can't be checked (compressed without a decoded
/// copy, or not text), which Redact mode leaves out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CredentialCheck {
    pub found: bool,
    pub unchecked: bool,
}

impl CredentialCheck {
    /// Whether Redact mode changes anything.
    pub fn any(self) -> bool {
        self.found || self.unchecked
    }

    fn both(self) -> bool {
        self.found && self.unchecked
    }
}

/// What [`write_har_checked`] in Redact mode would mask or leave out of
/// flow `id` (headers, URL parts, request and response bodies), and why.
/// Reads the bodies: blocking, not for the UI thread with large bodies.
/// Nothing for a flow no longer in the store.
pub fn flow_credential_check(
    store: &FlowStore,
    id: FlowId,
    is_secret: &dyn Fn(&str) -> bool,
) -> CredentialCheck {
    let mut check = CredentialCheck::default();
    let Some(d) = store.detail(id) else {
        return check;
    };
    let r = Redactor {
        mode: CredentialMode::Redact,
        is_secret,
    };
    check.found = r.meta_changes(&d);
    store.sync();
    for (side, info) in [(Side::Request, &d.req_body), (Side::Response, &d.res_body)] {
        if check.both() {
            break;
        }
        let (src, _) = source(store, id, side, info);
        match plan(&src, info, &r) {
            Plan::Omit(UNCHECKED) => check.unchecked = true,
            Plan::Omit(_) => check.found = true,
            _ => {}
        }
    }
    for m in store.ws_page(id, 0, MAX_WS_MESSAGES).messages {
        if check.both() {
            break;
        }
        match ws_message_text(&m, &r) {
            Some(Err(MESSAGE_UNCHECKED)) => check.unchecked = true,
            Some(Err(_)) => check.found = true,
            _ => {}
        }
    }
    check
}

/// [`flow_credential_check`] over all of `ids` (blocking); stops once both
/// cases are seen.
pub fn flows_credential_check(
    store: &FlowStore,
    ids: &[FlowId],
    is_secret: &dyn Fn(&str) -> bool,
) -> CredentialCheck {
    let mut all = CredentialCheck::default();
    for &id in ids {
        let one = flow_credential_check(store, id, is_secret);
        all.found |= one.found;
        all.unchecked |= one.unchecked;
        if all.both() {
            break;
        }
    }
    all
}

/// Whether exporting flow `id` without credentials would change it: what
/// [`write_har_checked`] masks or leaves out in Redact mode (headers, URL
/// parts, request and response bodies, including bodies that can't be
/// checked). Reads the bodies: blocking, not for the UI thread with large
/// bodies. `false` for a flow no longer in the store.
pub fn flow_has_credentials(
    store: &FlowStore,
    id: FlowId,
    is_secret: &dyn Fn(&str) -> bool,
) -> bool {
    flow_credential_check(store, id, is_secret).any()
}

/// [`flow_has_credentials`] for any of `ids` (blocking).
pub fn flows_have_credentials(
    store: &FlowStore,
    ids: &[FlowId],
    is_secret: &dyn Fn(&str) -> bool,
) -> bool {
    ids.iter()
        .any(|&id| flow_has_credentials(store, id, is_secret))
}

/// The body as the inside of a JSON string.
fn write_text(src: &Source<'_>, w: &mut dyn Write) -> io::Result<bool> {
    let mut carry = Vec::new();
    src.pages(|page, last| {
        let (piece, _) = next_text(&mut carry, page, last);
        let quoted = serde_json::to_vec(&piece)?;
        w.write_all(quoted.get(1..quoted.len().saturating_sub(1)).unwrap_or(b""))
    })
}

/// The body in base64 (pages are a multiple of 3; a short page's rest is
/// held back for the next).
fn write_base64(src: &Source<'_>, w: &mut dyn Write) -> io::Result<bool> {
    let mut carry: Vec<u8> = Vec::new();
    let complete = src.pages(|page, _| {
        carry.extend_from_slice(page);
        let whole = carry.len() - carry.len() % 3;
        w.write_all(STANDARD.encode(&carry[..whole]).as_bytes())?;
        carry.drain(..whole);
        Ok(())
    })?;
    w.write_all(STANDARD.encode(&carry).as_bytes())?;
    Ok(complete)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{EditMark, NewFlow, Origin, Original, StoreLimits, Transport};
    use crate::raw::{RequestHead, render_request_head};
    use time::OffsetDateTime;

    fn store(tmp: &tempfile::TempDir, limits: StoreLimits) -> FlowStore {
        FlowStore::new(tmp.path().join("flows-test"), limits)
    }

    fn h(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    fn begin(
        store: &FlowStore,
        path: &str,
        protocol: Option<Protocol>,
        req: Vec<Header>,
    ) -> FlowId {
        begin_from(store, path, protocol, req, Origin::Device)
    }

    fn begin_from(
        store: &FlowStore,
        path: &str,
        protocol: Option<Protocol>,
        req: Vec<Header>,
        origin: Origin,
    ) -> FlowId {
        store.begin(
            NewFlow {
                started: OffsetDateTime::UNIX_EPOCH,
                device: "Phone".into(),
                conn: 7,
                method: "POST".into(),
                scheme: "https".into(),
                host: "api.example.com".into(),
                path: path.into(),
                protocol,
                transport: Transport::Tcp,
                origin,
            },
            req,
        )
    }

    fn body(store: &FlowStore, id: FlowId, side: Side, bytes: &[u8]) {
        let mut sink = store.body_sink(id, side);
        for part in bytes.chunks(64 * 1024) {
            sink.write(part);
        }
        sink.close();
    }

    fn har(store: &FlowStore, ids: &[FlowId], mode: CredentialMode) -> (Value, String) {
        let mut out = Vec::new();
        write_har(store, ids, mode, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        (serde_json::from_str(&text).unwrap(), text)
    }

    #[test]
    fn har_is_valid_json_with_required_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let a = begin(
            &s,
            "/v1/items?q=a%20b&n=2",
            Some(Protocol::Http2),
            vec![h("Content-Type", "application/json")],
        );
        body(&s, a, Side::Request, br#"{"name":"x"}"#);
        s.respond(
            a,
            201,
            vec![
                h("Content-Type", "application/json; charset=utf-8"),
                h("Location", "/v1/items/9"),
            ],
        );
        body(&s, a, Side::Response, "{\"ok\":\"\u{e9}\"}".as_bytes());
        s.finish(a, FlowState::Complete);
        s.set_package_for_conn("Phone", 7, "com.example.app".into());
        let b = begin(&s, "/pending", Some(Protocol::Http1), vec![]);
        let (v, _) = har(&s, &[a, FlowId(999), b], CredentialMode::Keep);

        let log = &v["log"];
        assert_eq!(log["version"], "1.2");
        assert_eq!(log["creator"]["name"], "AndroidEmulator");
        assert_eq!(log["creator"]["version"], aemu_platform::app_version());
        let entries = log["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2, "the unknown id is left out");
        for e in entries {
            for key in [
                "startedDateTime",
                "time",
                "request",
                "response",
                "cache",
                "timings",
            ] {
                assert!(!e[key].is_null(), "{key}");
            }
            for key in ["send", "wait", "receive"] {
                assert!(e["timings"][key].is_number(), "{key}");
            }
            for key in [
                "method",
                "url",
                "httpVersion",
                "cookies",
                "headers",
                "queryString",
                "headersSize",
                "bodySize",
            ] {
                assert!(!e["request"][key].is_null(), "request.{key}");
            }
            for key in [
                "status",
                "statusText",
                "httpVersion",
                "cookies",
                "headers",
                "content",
                "redirectURL",
                "headersSize",
                "bodySize",
            ] {
                assert!(!e["response"][key].is_null(), "response.{key}");
            }
            assert!(e["response"]["content"]["size"].is_number());
            assert!(e["response"]["content"]["mimeType"].is_string());
            assert_eq!(e["_device"], "Phone");
            assert_eq!(e["_package"], "com.example.app");
        }
        let e = &entries[0];
        assert_eq!(e["startedDateTime"], "1970-01-01T00:00:00Z");
        assert_eq!(e["request"]["method"], "POST");
        assert_eq!(
            e["request"]["url"],
            "https://api.example.com/v1/items?q=a%20b&n=2"
        );
        assert_eq!(e["request"]["httpVersion"], "HTTP/2");
        assert_eq!(e["request"]["queryString"][0]["name"], "q");
        assert_eq!(e["request"]["queryString"][0]["value"], "a b");
        assert_eq!(e["request"]["headers"][0]["name"], "Content-Type");
        assert_eq!(e["request"]["postData"]["mimeType"], "application/json");
        assert_eq!(e["request"]["postData"]["text"], r#"{"name":"x"}"#);
        assert_eq!(e["response"]["status"], 201);
        assert_eq!(e["response"]["statusText"], "Created");
        assert_eq!(e["response"]["redirectURL"], "/v1/items/9");
        assert_eq!(e["response"]["content"]["text"], "{\"ok\":\"\u{e9}\"}");
        assert_eq!(
            e["response"]["content"]["mimeType"],
            "application/json; charset=utf-8"
        );
        assert!(e["response"]["content"]["encoding"].is_null());
        assert_eq!(e["_state"], "complete");
        let p = &entries[1];
        assert_eq!(p["request"]["httpVersion"], "HTTP/1.1");
        assert_eq!(p["response"]["status"], 0);
        assert!(p["request"]["postData"].is_null());
        assert_eq!(p["_state"], "pending");
    }

    #[test]
    fn binary_body_is_base64() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(
            &tmp,
            StoreLimits {
                mem_body: 1024,
                ..StoreLimits::default()
            },
        );
        let id = begin(&s, "/img", Some(Protocol::Http1), vec![]);
        s.respond(id, 200, vec![h("Content-Type", "image/png")]);
        // Spilled, over a page, not a multiple of 3.
        let bytes: Vec<u8> = (0..(1024 * 1024 + 7)).map(|i| (i % 256) as u8).collect();
        body(&s, id, Side::Response, &bytes);
        s.finish(id, FlowState::Complete);
        s.sync();
        let (v, _) = har(&s, &[id], CredentialMode::Keep);
        let c = &v["log"]["entries"][0]["response"]["content"];
        assert_eq!(c["encoding"], "base64");
        assert_eq!(c["size"], bytes.len());
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(c["text"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, bytes);
        assert!(c["_truncated"].is_null());
    }

    #[test]
    fn text_body_across_pages_keeps_every_character() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(
            &tmp,
            StoreLimits {
                mem_body: 1024,
                ..StoreLimits::default()
            },
        );
        let id = begin(&s, "/t", None, vec![]);
        s.respond(id, 200, vec![]);
        // Three-byte characters, so page edges fall inside them.
        let text = "a\u{20ac}\"\\\n".repeat(400_000);
        body(&s, id, Side::Response, text.as_bytes());
        s.finish(id, FlowState::Complete);
        s.sync();
        let (v, _) = har(&s, &[id], CredentialMode::Keep);
        let c = &v["log"]["entries"][0]["response"]["content"];
        assert!(c["encoding"].is_null());
        assert_eq!(c["text"].as_str().unwrap(), text);
        assert_eq!(v["log"]["entries"][0]["request"]["httpVersion"], "");
    }

    #[test]
    fn truncated_body_is_marked() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(
            &tmp,
            StoreLimits {
                mem_body: 1024,
                max_body: 8192,
                ..StoreLimits::default()
            },
        );
        let id = begin(&s, "/big", Some(Protocol::Http1), vec![]);
        s.respond(id, 200, vec![h("Content-Type", "text/plain")]);
        body(&s, id, Side::Response, &[b'z'; 10_000]);
        s.finish(id, FlowState::Complete);
        s.sync();
        let (v, _) = har(&s, &[id], CredentialMode::Keep);
        let e = &v["log"]["entries"][0];
        assert_eq!(e["response"]["content"]["_truncated"], true);
        assert_eq!(
            e["response"]["content"]["text"].as_str().unwrap().len(),
            8192
        );
        assert_eq!(e["response"]["bodySize"], 10_000);
    }

    #[test]
    fn redact_mode_masks_credential_headers() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let id = begin(
            &s,
            "/me",
            Some(Protocol::Http1),
            vec![
                h("Authorization", "Bearer SECRETAUTH"), // secret-scan:allow
                h("Proxy-Authorization", "Basic SECRETPROXY"),
                h("Cookie", "sid=SECRETCOOKIE; theme=dark"),
                h("Accept", "*/*"),
            ],
        );
        s.respond(
            id,
            200,
            vec![h("Set-Cookie", "sid=SECRETSET; Path=/; HttpOnly")],
        );
        s.finish(id, FlowState::Complete);
        let (v, text) = har(&s, &[id], CredentialMode::Redact);
        assert!(!text.contains("SECRET"), "{text}");
        let req = &v["log"]["entries"][0]["request"];
        let res = &v["log"]["entries"][0]["response"];
        for i in 0..3 {
            assert_eq!(req["headers"][i]["value"], "[redacted]");
        }
        assert_eq!(req["headers"][3]["value"], "*/*");
        assert_eq!(res["headers"][0]["value"], "[redacted]");
        assert_eq!(req["cookies"][0]["name"], "sid");
        assert_eq!(req["cookies"][0]["value"], "[redacted]");
        assert_eq!(res["cookies"][0]["value"], "[redacted]");
        let (kept, text) = har(&s, &[id], CredentialMode::Keep);
        assert!(text.contains("SECRETCOOKIE"));
        assert_eq!(
            kept["log"]["entries"][0]["request"]["cookies"][1]["name"],
            "theme"
        );
        assert_eq!(
            kept["log"]["entries"][0]["request"]["cookies"][1]["value"],
            "dark"
        );
        assert_eq!(
            kept["log"]["entries"][0]["response"]["cookies"][0]["value"],
            "SECRETSET"
        );
    }

    #[test]
    fn redact_with_secret_rules_omits_flagged_bodies_and_query_values() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let id = begin(
            &s,
            "/login?pw=hunter2&page=1",
            Some(Protocol::Http1),
            vec![h("X-Key", "hunter2")],
        );
        let mut req = vec![b'a'; 9000];
        req.extend_from_slice(b"&pw=hunter2");
        body(&s, id, Side::Request, &req);
        s.respond(id, 200, vec![]);
        body(&s, id, Side::Response, b"ok");
        s.finish(id, FlowState::Complete);
        let is_secret = |t: &str| t.get(..t.len().min(4096)).unwrap_or(t).contains("hunter2");
        let mut out = Vec::new();
        write_har_checked(&s, &[id], CredentialMode::Redact, &is_secret, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        let e = &v["log"]["entries"][0];
        assert_eq!(
            e["request"]["url"],
            "https://api.example.com/login?pw=[redacted]&page=1"
        );
        assert_eq!(e["request"]["headers"][0]["value"], "[redacted]");
        assert_eq!(
            e["request"]["postData"]["text"],
            "[body omitted: contains credentials]"
        );
        assert_eq!(e["request"]["postData"]["_omitted"], true);
        assert_eq!(e["response"]["content"]["text"], "ok");
    }

    #[test]
    fn har_redact_masks_token_params_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let id = begin(
            &s,
            "/a?sid=s9z8&token=tk7q&page=1",
            Some(Protocol::Http1),
            vec![],
        );
        s.respond(id, 200, vec![]);
        s.finish(id, FlowState::Complete);
        let never = |_: &str| false;
        let mut out = Vec::new();
        write_har_checked(&s, &[id], CredentialMode::Redact, &never, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        let e = &v["log"]["entries"][0];
        assert_eq!(
            e["request"]["url"],
            "https://api.example.com/a?sid=[redacted]&token=[redacted]&page=1"
        );
        assert_eq!(e["request"]["queryString"][0]["value"], "[redacted]");
        assert_eq!(e["request"]["queryString"][1]["value"], "[redacted]");
        assert_eq!(e["request"]["queryString"][2]["value"], "1");
        assert!(!text.contains("s9z8") && !text.contains("tk7q"), "{text}");
        let mut out = Vec::new();
        write_har_checked(&s, &[id], CredentialMode::Keep, &never, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("sid=s9z8"));
    }

    #[test]
    fn har_without_credentials_masks_pass() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let id = begin(
            &s,
            "/login?user=jane&pass=PwVALUE77&boarding=pass",
            Some(Protocol::Http1),
            vec![],
        );
        s.respond(id, 200, vec![]);
        s.finish(id, FlowState::Complete);
        let never = |_: &str| false;
        let mut out = Vec::new();
        write_har_checked(&s, &[id], CredentialMode::Redact, &never, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["log"]["entries"][0]["request"]["url"],
            "https://api.example.com/login?user=jane&pass=[redacted]&boarding=pass"
        );
        assert!(!text.contains("PwVALUE77"), "{text}");
        assert!(crate::is_token_param("Pass") && crate::is_password_param("client-secret"));
        assert!(!crate::is_password_param("passport") && !crate::is_password_param("token"));
    }

    #[test]
    fn export_strips_userinfo() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let id = s.begin(
            NewFlow {
                started: OffsetDateTime::UNIX_EPOCH,
                device: "Phone".into(),
                conn: 7,
                method: "GET".into(),
                scheme: "https".into(),
                host: "jane:UiVALUE88@api.example.com".into(),
                path: "/a".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: Origin::Device,
            },
            vec![],
        );
        s.respond(id, 200, vec![]);
        s.finish(id, FlowState::Complete);
        let never = |_: &str| false;
        let mut out = Vec::new();
        write_har_checked(&s, &[id], CredentialMode::Redact, &never, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["log"]["entries"][0]["request"]["url"],
            "https://api.example.com/a"
        );
        assert!(
            !text.contains("UiVALUE88") && !text.contains("jane"),
            "{text}"
        );
        // So does Copy as cURL without credentials.
        let d = s.detail(id).unwrap();
        let curl = crate::to_curl(&d, None, CredentialMode::Redact);
        assert!(!format!("{curl:?}").contains("UiVALUE88"), "{curl:?}");
        // Keep mode keeps the URL as recorded.
        let mut out = Vec::new();
        write_har_checked(&s, &[id], CredentialMode::Keep, &never, &mut out).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("jane:UiVALUE88@"));
    }

    #[test]
    fn export_over_the_cap_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let id = begin(&s, "/", None, vec![]);
        body(&s, id, Side::Request, &[b'q'; 5000]);
        let mut out = Vec::new();
        let r = write_capped(&s, &[id], CredentialMode::Keep, &|_| false, &mut out, 4096);
        assert!(matches!(r, Err(ExportError::TooLarge)), "{r:?}");
        assert!(out.len() <= 4096);
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).unwrap();
        e.finish().unwrap()
    }

    fn checked(s: &FlowStore, id: FlowId, mode: CredentialMode) -> (Value, String) {
        let mut out = Vec::new();
        write_har_checked(s, &[id], mode, &test_secret, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        (serde_json::from_str(&text).unwrap(), text)
    }

    fn test_secret(t: &str) -> bool {
        t.get(..t.len().min(4096)).unwrap_or(t).contains("hunter2")
    }

    /// A flow with a gzip request body and a gzip response body (no
    /// decoded copies yet).
    fn gzip_flow(s: &FlowStore, plain: &[u8]) -> FlowId {
        let id = begin(
            s,
            "/token",
            Some(Protocol::Http1),
            vec![h("Content-Encoding", "gzip")],
        );
        body(s, id, Side::Request, &gzip(plain));
        s.respond(
            id,
            200,
            vec![
                h("Content-Encoding", "gzip"),
                h("Content-Type", "application/json"),
            ],
        );
        body(s, id, Side::Response, &gzip(plain));
        s.finish(id, FlowState::Complete);
        id
    }

    #[test]
    fn redact_omits_a_compressed_body_without_a_decoded_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let plain = br#"{"access_token":"hunter2-abcdef"}"#;
        let id = gzip_flow(&s, plain);
        let raw_b64 = STANDARD.encode(gzip(plain));
        let (v, text) = checked(&s, id, CredentialMode::Redact);
        assert!(
            !text.contains(&raw_b64[..16]),
            "no compressed bytes: {text}"
        );
        let e = &v["log"]["entries"][0];
        for body in [&e["request"]["postData"], &e["response"]["content"]] {
            assert_eq!(body["text"], UNCHECKED, "{body}");
            assert_eq!(body["_omitted"], true);
            assert!(body["encoding"].is_null());
        }
        assert!(flow_has_credentials(&s, id, &test_secret));
        // Keep mode still exports them (as base64).
        let (v, _) = checked(&s, id, CredentialMode::Keep);
        assert_eq!(
            v["log"]["entries"][0]["response"]["content"]["encoding"],
            "base64"
        );
    }

    #[test]
    fn redact_scans_the_decoded_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let secret = br#"{"access_token":"hunter2-abcdef"}"#;
        let id = gzip_flow(&s, secret);
        for side in [Side::Request, Side::Response] {
            s.store_decoded(id, side, &secret[..]).unwrap();
        }
        let (v, text) = checked(&s, id, CredentialMode::Redact);
        assert!(!text.contains("hunter2"), "{text}");
        let e = &v["log"]["entries"][0];
        for body in [&e["request"]["postData"], &e["response"]["content"]] {
            assert_eq!(body["text"], OMITTED, "{body}");
        }
        assert!(flow_has_credentials(&s, id, &test_secret));

        let clean = br#"{"ok":true}"#;
        let id = gzip_flow(&s, clean);
        for side in [Side::Request, Side::Response] {
            s.store_decoded(id, side, &clean[..]).unwrap();
        }
        let (v, _) = checked(&s, id, CredentialMode::Redact);
        let e = &v["log"]["entries"][0];
        assert_eq!(e["request"]["postData"]["text"], r#"{"ok":true}"#);
        assert_eq!(e["response"]["content"]["text"], r#"{"ok":true}"#);
        assert!(!flow_has_credentials(&s, id, &test_secret));
    }

    #[test]
    fn redact_omits_bodies_that_are_not_text() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let id = begin(&s, "/img", Some(Protocol::Http1), vec![]);
        s.respond(id, 200, vec![h("Content-Type", "image/png")]);
        body(&s, id, Side::Response, &[0x89, b'P', b'N', b'G', 0, 0xff]);
        s.finish(id, FlowState::Complete);
        let (v, _) = checked(&s, id, CredentialMode::Redact);
        assert_eq!(
            v["log"]["entries"][0]["response"]["content"]["text"],
            UNCHECKED
        );
        assert!(flow_has_credentials(&s, id, &test_secret));
    }

    #[test]
    fn flow_has_credentials_sees_response_bodies_and_clean_flows() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let id = begin(&s, "/me", Some(Protocol::Http1), vec![]);
        s.respond(id, 200, vec![]);
        body(&s, id, Side::Response, b"{\"t\":\"hunter2\"}");
        s.finish(id, FlowState::Complete);
        assert!(flow_has_credentials(&s, id, &test_secret));
        let clean = begin(&s, "/ok", Some(Protocol::Http1), vec![h("Accept", "*/*")]);
        s.respond(clean, 200, vec![]);
        body(&s, clean, Side::Response, b"fine");
        s.finish(clean, FlowState::Complete);
        assert!(!flow_has_credentials(&s, clean, &test_secret));
        assert!(!flow_has_credentials(&s, FlowId(999), &test_secret));
        // Cookie names the rules flag are masked in the cookie array too.
        let c = begin(&s, "/", None, vec![h("Cookie", "hunter2=1; a=2")]);
        let (v, text) = checked(&s, c, CredentialMode::Redact);
        assert!(!text.contains("hunter2"), "{text}");
        assert_eq!(
            v["log"]["entries"][0]["request"]["cookies"][0]["name"],
            "[redacted]"
        );
        assert_eq!(v["log"]["entries"][0]["request"]["cookies"][1]["name"], "a");
    }

    #[test]
    fn credential_check_tells_found_from_unchecked() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let secret = begin(&s, "/me", Some(Protocol::Http1), vec![]);
        s.respond(secret, 200, vec![]);
        body(&s, secret, Side::Response, b"{\"t\":\"hunter2\"}");
        s.finish(secret, FlowState::Complete);
        let binary = begin(&s, "/img", Some(Protocol::Http1), vec![]);
        s.respond(binary, 200, vec![]);
        body(&s, binary, Side::Response, &[0, 159, 146, 150]);
        s.finish(binary, FlowState::Complete);
        let clean = begin(&s, "/ok", Some(Protocol::Http1), vec![]);
        s.respond(clean, 200, vec![]);
        body(&s, clean, Side::Response, b"fine");
        s.finish(clean, FlowState::Complete);
        let check = |ids: &[FlowId]| flows_credential_check(&s, ids, &test_secret);
        assert_eq!(
            check(&[secret]),
            CredentialCheck {
                found: true,
                unchecked: false
            }
        );
        assert_eq!(
            check(&[binary]),
            CredentialCheck {
                found: false,
                unchecked: true
            }
        );
        assert_eq!(
            check(&[clean, binary, secret]),
            CredentialCheck {
                found: true,
                unchecked: true
            }
        );
        assert!(!check(&[clean, FlowId(999)]).any());
        assert!(check(&[binary]).any());
        // The yes/no form agrees.
        assert!(flow_has_credentials(&s, binary, &test_secret));
        assert!(!flow_has_credentials(&s, clean, &test_secret));
        assert_eq!(
            flow_credential_check(&s, secret, &test_secret),
            check(&[secret])
        );
    }

    #[test]
    fn edited_flow_exports_the_wire_version_with_edited_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let sent = vec![h("X-Device", "original")];
        let a = begin(&s, "/v1/device", Some(Protocol::Http1), sent.clone());
        let original = Original {
            body_changed: false,
            head: render_request_head(&RequestHead {
                method: "POST".into(),
                target: "/v1/device".into(),
                headers: sent,
            }),
            body: Some(b"device body".to_vec()),
        };
        s.edit_request(
            a,
            &RequestHead {
                method: "PUT".into(),
                target: "/v1/edited?x=1".into(),
                headers: vec![h("X-Wire", "edited")],
            },
            EditMark {
                rules: false,
                hand: true,
            },
            Some(original),
            &[],
        );
        body(&s, a, Side::Request, b"wire body");
        s.respond(a, 200, vec![]);
        s.finish(a, FlowState::Complete);
        let b = begin(&s, "/plain", Some(Protocol::Http1), vec![]);
        s.finish(b, FlowState::Complete);
        let (v, text) = har(&s, &[a, b], CredentialMode::Keep);
        let entries = v["log"]["entries"].as_array().unwrap();
        let e = &entries[0];
        assert_eq!(e["request"]["method"], "PUT");
        assert_eq!(e["request"]["url"], "https://api.example.com/v1/edited?x=1");
        let names: Vec<&str> = e["request"]["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["X-Wire"]);
        assert_eq!(e["request"]["postData"]["text"], "wire body");
        assert_eq!(e["_edited"], true);
        assert_eq!(e["_origin"], "device");
        assert!(
            !text.contains("device body"),
            "the original is not exported"
        );
        assert!(!text.contains("X-Device"));
        assert_eq!(entries[1]["_edited"], false);
        assert_eq!(entries[1]["_origin"], "device");
        // A response-side edit counts as edited too.
        s.edit_response(
            b,
            &crate::raw::ResponseHead {
                status: 418,
                reason: String::new(),
                headers: vec![],
            },
            EditMark {
                rules: true,
                hand: false,
            },
            None,
            &["teapot".into()],
        );
        let (v, _) = har(&s, &[b], CredentialMode::Keep);
        assert_eq!(v["log"]["entries"][0]["_edited"], true);
        assert_eq!(v["log"]["entries"][0]["response"]["status"], 418);
    }

    #[test]
    fn repeater_flow_has_origin_repeater() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(&tmp, StoreLimits::default());
        let a = begin_from(
            &s,
            "/again",
            Some(Protocol::Http1),
            vec![],
            Origin::Repeater,
        );
        let b = begin_from(&s, "/fuzz", Some(Protocol::Http1), vec![], Origin::Intruder);
        let (v, _) = har(&s, &[a, b], CredentialMode::Keep);
        let entries = v["log"]["entries"].as_array().unwrap();
        assert_eq!(entries[0]["_origin"], "repeater");
        assert_eq!(entries[0]["_edited"], false);
        assert_eq!(entries[1]["_origin"], "intruder");
    }
}
