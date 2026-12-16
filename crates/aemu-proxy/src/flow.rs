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
    /// The app that opened the connection. Always inferred (matched by time
    /// on a Research device, a best-effort label, never certain): shown as
    /// such. `unknown` when it couldn't be told; `None` until decided.
    pub package: Option<String>,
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

/// `Debug` shows the summary's safe form, header names and lengths, and
/// the body facts (no bytes).
#[derive(Debug, Clone)]
pub struct FlowDetail {
    pub summary: FlowSummary,
    pub req_headers: Vec<Header>,
    pub res_headers: Vec<Header>,
    pub headers_truncated: bool,
    pub req_body: BodyInfo,
    pub res_body: BodyInfo,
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
        };
        let detail = FlowDetail {
            summary: s.clone(),
            req_headers: vec![],
            res_headers: vec![],
            headers_truncated: false,
            req_body: BodyInfo::default(),
            res_body: BodyInfo::default(),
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
}
