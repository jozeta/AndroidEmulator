//! The flow model: one request/response exchange seen by the proxy.
//!
//! Every string and byte here came from device or network traffic and is
//! untrusted: it is cut to the store's limits, and the UI shows it only as
//! sanitized plain text. Header values are never part of `Debug` output.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// A flow's id, assigned by the store in increasing order (never reused,
/// also not after `clear`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FlowId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Http1,
    Http2,
}

impl Protocol {
    /// The short label shown in the table.
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Http1 => "HTTP/1.1",
            Protocol::Http2 => "h2",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowState {
    Pending,
    Complete,
    Error(String),
    /// An intercepted TLS connection the client gave up on before sending a
    /// request; the label is chosen when drawn (Task 8, design decisions).
    TlsRejected,
}

impl fmt::Debug for FlowState {
    /// An error's text only by its length: it may quote traffic.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowState::Pending => f.write_str("Pending"),
            FlowState::Complete => f.write_str("Complete"),
            FlowState::Error(text) => write!(f, "Error(<{} bytes>)", text.len()),
            FlowState::TlsRejected => f.write_str("TlsRejected"),
        }
    }
}

/// A path for `Debug` output: without its query, which often carries tokens.
pub(crate) fn path_without_query(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or("")
}

/// One header line. `value` is raw bytes (headers need not be UTF-8); in a
/// session file it is base64.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub name: String,
    #[serde(with = "base64_bytes")]
    pub value: Vec<u8>,
}

/// Raw bytes as one standard base64 string.
mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        STANDARD
            .decode(text.as_bytes())
            .map_err(|_| serde::de::Error::custom("a header value is not base64"))
    }
}

impl fmt::Debug for Header {
    /// The name and the value's length only: values may carry credentials.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("value", &format_args!("<{} bytes>", self.value.len()))
            .finish()
    }
}

/// Who sent a flow's request: the device, or the owner from the Repeater or
/// the Intruder.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    Device,
    Repeater,
    Intruder,
}

impl Origin {
    /// The name used in exports (`_origin` in HAR).
    pub fn label(self) -> &'static str {
        match self {
            Origin::Device => "device",
            Origin::Repeater => "repeater",
            Origin::Intruder => "intruder",
        }
    }
}

/// How a flow's app was named: matched by time (a best-effort label), or
/// certain because the connection came through the app's own redirect
/// (M7 F21, D21.8: its uid's transparent listener received it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppSource {
    #[default]
    Inferred,
    Redirect,
}

impl AppSource {
    /// Whether this is the default (kept out of a saved record, so older
    /// versions read the file unchanged).
    pub fn is_inferred(&self) -> bool {
        *self == AppSource::Inferred
    }
}

/// How one side of a flow was changed before it went on: by match-and-
/// replace rules, by hand (a held message edited), or both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EditMark {
    pub rules: bool,
    pub hand: bool,
}

impl EditMark {
    pub fn is_edited(self) -> bool {
        self.rules || self.hand
    }

    /// Both marks together (a later edit adds to an earlier one).
    pub(crate) fn union(self, other: EditMark) -> EditMark {
        EditMark {
            rules: self.rules || other.rules,
            hand: self.hand || other.hand,
        }
    }
}

/// One side of a flow as the device (request) or the server (response)
/// sent it, before any edit: the head as text (rendered with
/// `render_request_head` / `render_response_head`) and the body, `None`
/// when it wasn't kept (too large, or not read). Untrusted. `Debug` shows
/// lengths only. In a session file the head is in the flow list and the
/// body is its own entry, so `body` is not serialized.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Original {
    pub head: String,
    #[serde(skip)]
    pub body: Option<Vec<u8>>,
    /// Whether the edit changed the body's bytes, set where the edit was
    /// applied (the edited body against the one held, or a rule's body
    /// result against the body read). Kept when the body itself is let go
    /// of, so a dropped original still says the body changed.
    #[serde(default)]
    pub body_changed: bool,
}

impl fmt::Debug for Original {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("Original");
        s.field("head", &format_args!("<{} bytes>", self.head.len()));
        match &self.body {
            Some(body) => s.field("body", &format_args!("<{} bytes>", body.len())),
            None => s.field("body", &format_args!("<not kept>")),
        };
        s.field("body_changed", &self.body_changed);
        s.finish()
    }
}

/// What happened to a message held at a breakpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HoldOutcome {
    /// Sent on unchanged by the owner.
    Forwarded,
    /// Sent on after an edit.
    Edited,
    /// Not sent on.
    Dropped,
    /// Sent on unchanged when the hold timed out.
    AutoForwarded,
    /// Sent on unchanged when interception was turned off or the queue let go.
    Released,
}

/// What the proxy knows when a request starts; the store assigns id and seq.
#[derive(Clone)]
pub struct NewFlow {
    pub started: OffsetDateTime,
    pub device: String,
    pub conn: u64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub protocol: Option<Protocol>,
    pub transport: Transport,
    pub origin: Origin,
}

impl fmt::Debug for NewFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewFlow")
            .field("started", &self.started)
            .field("device", &self.device)
            .field("conn", &self.conn)
            .field("method", &self.method)
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("path", &path_without_query(&self.path))
            .field("protocol", &self.protocol)
            .field("transport", &self.transport)
            .field("origin", &self.origin)
            .finish()
    }
}

/// One row of the traffic table. `seq` changes whenever the row does.
#[derive(Clone)]
pub struct FlowSummary {
    pub id: FlowId,
    pub seq: u64,
    pub conn: u64,
    pub started: OffsetDateTime,
    pub device: String,
    /// The app that opened the connection. Inferred (matched by time on a
    /// Research device, a best-effort label, never certain) unless
    /// `app_source` is [`AppSource::Redirect`]. `unknown` when it couldn't
    /// be told; `None` until decided.
    pub package: Option<String>,
    /// How `package` was found.
    pub app_source: AppSource,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    /// Bytes seen on the wire (also beyond the stored cut).
    pub req_size: u64,
    pub res_size: u64,
    pub duration_ms: Option<u64>,
    pub state: FlowState,
    pub transport: Transport,
    pub protocol: Option<Protocol>,
    pub origin: Origin,
    /// Whether the request or the response was changed before it went on
    /// (the flow then shows what was sent; the original is in the detail).
    pub req_edit: EditMark,
    pub res_edit: EditMark,
    /// WebSocket messages seen on this flow (kept or only counted; at most
    /// `u32::MAX`). Non-zero only for a WebSocket.
    pub ws_messages: u32,
}

impl FlowSummary {
    /// The request's URL: `scheme://host` and the path (with its query).
    /// Untrusted text, as recorded (already cut to the store's URL limit).
    pub fn url(&self) -> String {
        let sep = if self.path.is_empty() || self.path.starts_with('/') {
            ""
        } else {
            "/"
        };
        format!("{}://{}{sep}{}", self.scheme, self.host, self.path)
    }

    /// The app label for exports and filters: `unknown` when not known.
    pub fn package_label(&self) -> &str {
        self.package.as_deref().unwrap_or("unknown")
    }
}

impl fmt::Debug for FlowSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowSummary")
            .field("id", &self.id)
            .field("seq", &self.seq)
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
            .field("origin", &self.origin)
            .field("req_edit", &self.req_edit)
            .field("res_edit", &self.res_edit)
            .field("ws_messages", &self.ws_messages)
            .finish()
    }
}

/// A stored body: `len` bytes kept (at most `max_body`), `truncated` when
/// more was seen or the spill could not keep up. `sha256` (lower hex) is of
/// the stored bytes, set once the body is complete. `decoded` is the size of
/// a decoded copy and whether it was cut.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyInfo {
    pub len: u64,
    pub truncated: bool,
    pub encoding: Option<String>,
    pub sha256: Option<String>,
    pub decoded: Option<(u64, bool /* truncated */)>,
}

/// `Debug` shows the summary's safe form, header names and lengths, the
/// body facts and the originals' lengths (no bytes).
///
/// The headers and bodies are what went on the wire (after any edit); an
/// edited side keeps what the device or server sent first in
/// `req_original` / `res_original`.
#[derive(Debug, Clone)]
pub struct FlowDetail {
    pub summary: FlowSummary,
    pub req_headers: Vec<Header>,
    pub res_headers: Vec<Header>,
    pub headers_truncated: bool,
    pub req_body: BodyInfo,
    pub res_body: BodyInfo,
    pub req_original: Option<Original>,
    pub res_original: Option<Original>,
    /// The names of the rules that changed this flow (at most 16).
    pub rules_applied: Vec<String>,
    /// What happened to the request or response held at a breakpoint.
    pub req_hold: Option<HoldOutcome>,
    pub res_hold: Option<HoldOutcome>,
    /// The response's trailers (at most 64 and 8 KiB).
    pub trailers: Vec<Header>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BodyForm {
    Raw,
    Decoded,
}

/// The store's caps. `Default` is the design's values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreLimits {
    /// Flows kept; beyond it the oldest is dropped and counted.
    pub max_flows: usize,
    /// A body stays in memory up to this size, larger ones are spilled.
    pub mem_body: usize,
    /// All in-memory bodies together; beyond it new bodies are spilled.
    pub mem_total: usize,
    /// Bytes stored per body (and per decoded copy); beyond it: cut.
    pub max_body: u64,
    /// Headers kept per side.
    pub max_headers: usize,
    /// Header bytes (names plus values) kept per side.
    pub max_header_bytes: usize,
    /// Longest URL (scheme, host and path together); longer ones are cut.
    pub max_url: usize,
    /// Memory for everything but bodies (texts, headers, per-flow overhead)
    /// over all flows; beyond it the oldest flows are dropped and counted.
    pub max_meta: usize,
    /// Disk for spill files (raw and decoded) together; beyond it the
    /// oldest flows are dropped, then the new body is cut.
    pub max_spill_total: u64,
    /// Spill files open for writing at once; beyond it a body that needs
    /// to spill is cut at its in-memory part.
    pub max_open_spills: usize,
}

impl Default for StoreLimits {
    fn default() -> Self {
        StoreLimits {
            max_flows: 50_000,
            mem_body: 256 * 1024,
            mem_total: 128 * 1024 * 1024,
            max_body: 64 * 1024 * 1024,
            max_headers: 200,
            max_header_bytes: 64 * 1024,
            max_url: 16 * 1024,
            max_meta: 256 * 1024 * 1024,
            max_spill_total: 4 * 1024 * 1024 * 1024,
            max_open_spills: 64,
        }
    }
}

/// One incremental pull: the rows changed since the given seq (oldest change
/// first), where to continue, the store's epoch (bumped by `clear`) and the
/// oldest flow still kept (rows below it were dropped).
#[derive(Debug, Clone)]
pub struct Pull {
    pub rows: Vec<FlowSummary>,
    pub next_seq: u64,
    pub epoch: u64,
    pub oldest_id: FlowId,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_labels() {
        assert_eq!(Protocol::Http1.label(), "HTTP/1.1");
        assert_eq!(Protocol::Http2.label(), "h2");
    }

    #[test]
    fn header_debug_hides_the_value() {
        let h = Header {
            name: "Authorization".into(),
            value: b"Bearer abc.def".to_vec(), // secret-scan:allow
        };
        let text = format!("{h:?}");
        assert!(text.contains("Authorization"));
        assert!(text.contains("14 bytes"));
        assert!(!text.contains("abc"));
    }

    #[test]
    fn default_limits_are_the_design_values() {
        let l = StoreLimits::default();
        assert_eq!(l.max_flows, 50_000);
        assert_eq!(l.mem_body, 262_144);
        assert_eq!(l.mem_total, 134_217_728);
        assert_eq!(l.max_body, 67_108_864);
        assert_eq!(l.max_headers, 200);
        assert_eq!(l.max_header_bytes, 65_536);
        assert_eq!(l.max_url, 16_384);
        assert_eq!(l.max_meta, 268_435_456);
        assert_eq!(l.max_spill_total, 4_294_967_296);
        assert_eq!(l.max_open_spills, 64);
    }

    fn summary() -> FlowSummary {
        FlowSummary {
            id: FlowId(3),
            seq: 9,
            conn: 1,
            started: OffsetDateTime::UNIX_EPOCH,
            device: "emulator-5554".into(),
            package: Some("com.example".into()),
            app_source: AppSource::Inferred,
            method: "GET".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            path: "/login?token=QUERYSECRET".into(),
            status: Some(200),
            content_type: None,
            req_size: 1,
            res_size: 2,
            duration_ms: None,
            state: FlowState::Error("upstream said ERRSECRET".into()),
            transport: Transport::Tcp,
            protocol: Some(Protocol::Http2),
            origin: Origin::Device,
            req_edit: EditMark::default(),
            res_edit: EditMark::default(),
            ws_messages: 0,
        }
    }

    #[test]
    fn debug_of_rows_hides_query_and_error_text() {
        let s = summary();
        let new = NewFlow {
            started: s.started,
            device: s.device.clone(),
            conn: 1,
            method: "GET".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            path: s.path.clone(),
            protocol: None,
            transport: Transport::Tcp,
            origin: Origin::Repeater,
        };
        let detail = FlowDetail {
            summary: s.clone(),
            req_headers: vec![],
            res_headers: vec![],
            headers_truncated: false,
            req_body: BodyInfo::default(),
            res_body: BodyInfo::default(),
            req_original: Some(Original {
                body_changed: false,
                head: "GET /login?token=QUERYSECRET HTTP/1.1\r\n\r\n".into(),
                body: None,
            }),
            res_original: None,
            rules_applied: vec![],
            req_hold: Some(HoldOutcome::Edited),
            res_hold: None,
            trailers: vec![],
        };
        for text in [
            format!("{s:?}"),
            format!("{new:?}"),
            format!("{detail:?}"),
            format!("{:?}", s.state),
        ] {
            assert!(!text.contains("QUERYSECRET"), "{text}");
            assert!(!text.contains("ERRSECRET"), "{text}");
        }
        assert!(format!("{s:?}").contains("/login"));
        assert!(format!("{:?}", s.state).contains("23 bytes"));
    }

    #[test]
    fn original_debug_shows_lengths_only() {
        let o = Original {
            body_changed: false,
            head: "POST /a?key=HEADSECRET HTTP/1.1\r\nAuthorization: Bearer HDRSECRET\r\n\r\n"
                .into(), // secret-scan:allow
            body: Some(b"password=BODYSECRET".to_vec()),
        };
        let text = format!("{o:?}");
        for secret in ["HEADSECRET", "HDRSECRET", "BODYSECRET", "POST", "/a"] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains(&format!("{} bytes", o.head.len())), "{text}");
        assert!(text.contains("19 bytes"), "{text}");
        let none = Original {
            body_changed: false,
            head: String::new(),
            body: None,
        };
        assert!(format!("{none:?}").contains("not kept"), "{none:?}");
    }

    #[test]
    fn edit_marks_and_origins() {
        assert!(!EditMark::default().is_edited());
        assert!(
            EditMark {
                rules: true,
                hand: false
            }
            .is_edited()
        );
        assert!(
            EditMark {
                rules: false,
                hand: true
            }
            .is_edited()
        );
        assert_eq!(Origin::default(), Origin::Device);
        assert_eq!(Origin::Device.label(), "device");
        assert_eq!(Origin::Repeater.label(), "repeater");
        assert_eq!(Origin::Intruder.label(), "intruder");
        assert_eq!(
            serde_json::to_string(&Origin::Repeater).unwrap(),
            "\"repeater\""
        );
    }
}
