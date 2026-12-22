//! The traffic filter: one line of text that filters recorded flows, and
//! the table's sort.
//!
//! Tokens are separated by spaces and all must match (AND); the tokenizer
//! and [`QueryError`] are the Logcat query's:
//!
//! - `word` matches the URL (`scheme://host/path?query`), ignoring case.
//! - `host:x`, `device:x`, `package:x` (the inferred app, `unknown` when
//!   not known), `type:x` (the content type): substring, ignoring case.
//!   `device:=x` and `package:=x` ask for the whole name (what the Traffic
//!   tab's Device and App pickers write).
//! - `path:x`: substring of the path (with its query), ignoring case.
//! - `method:get` (exact, ignoring case), or a list `method:get,post`
//!   (any of them); `method:other` is any method but the eight common ones
//!   ([`COMMON_METHODS`]).
//! - `status:404`, a class `status:4xx`, or `status:none` (no response).
//! - `kind:html` or a list `kind:html,css`: the file kind ([`flow_kind`]).
//! - `size:>100k` (response size) and `reqsize:<=2m` (request size):
//!   `>`, `>=`, `<`, `<=` or `=` (the default), units `b`, `k`/`kb`,
//!   `m`/`mb` (1024-based). `duration:>500` in `ms` (the default) or `s`;
//!   a flow without a duration never matches.
//! - `scheme:http|https|ws|wss|tunnel` (`tunnel`: a CONNECT tunnel that
//!   was relayed without being inspected); `proto:h1|h2|quic|ws` (`ws`: a
//!   WebSocket, plain or over TLS).
//! - `is:error` (the exchange failed in the proxy or upstream),
//!   `is:tls-rejected` (the app refused our certificate), `is:tunnel` (a
//!   CONNECT tunnel whose TLS was decrypted; the live proxy records only
//!   its requests, so this finds such rows in opened sessions; see
//!   [`is_decrypted_tunnel`]).
//! - `is:edited` (a rule or the owner changed the request or response),
//!   or more precisely `edited:hand` (the owner changed it in Intercept),
//!   `edited:rules` (a Match & Replace rule or Remove HSTS did) and `edited:any` (either),
//!   `is:sent` (the owner sent it from the Repeater or the Intruder),
//!   `is:websocket` (a WebSocket upgrade, whether it opened or not; see
//!   [`is_websocket`]).
//! - `is:finding` (a passive check found something) and `finding:<kind>`
//!   (`FindingKind::id`, e.g. `finding:token-in-url`): decided by the
//!   [`FlowFacts`] source; a flow not checked yet has none.
//! - Content keys: `body:x` (either body), `header:x` (any header line,
//!   `name: value`), `req:x` and `res:x` (headers and body of one side):
//!   substring, ignoring case, over at most 1 MiB of a body (gzip and
//!   deflate decoded). A body that can't be read never matches, not even
//!   negated. They need the body text, so they are decided by a
//!   [`FlowFacts`] source or, for Intercept, on the paused message
//!   ([`ContentQuery`]); without either, the row is hidden.
//! - A leading `-` negates any token; values may be quoted:
//!   `type:"text/html"`.
//!
//! A bad token becomes a [`QueryError`] and is skipped; the rest still
//! applies. Plain substring tests only (no regular expressions).

#[cfg(test)]
use crate::analysis::body_text;
use crate::findings::FindingKind;
use crate::logquery::{
    MAX_QUERY_CHARS, QueryError, TIME_HELP, Token, parse_query_time_ms, tokenize,
};
use aemu_proxy::{FlowId, FlowState, FlowSummary, Header, Origin, Protocol, Transport};
use std::cmp::Ordering;

/// The methods the Filters panel names; `method:other` is any other.
pub const COMMON_METHODS: [&str; 8] = [
    "get", "post", "put", "patch", "delete", "head", "options", "connect",
];

/// What kind of file a flow's response is (see [`flow_kind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowKind {
    Html,
    Script,
    Css,
    Image,
    Font,
    Media,
    Json,
    Xml,
    /// Other text.
    Doc,
    Binary,
    Other,
}

impl FlowKind {
    pub const ALL: [FlowKind; 11] = [
        FlowKind::Html,
        FlowKind::Script,
        FlowKind::Css,
        FlowKind::Image,
        FlowKind::Font,
        FlowKind::Media,
        FlowKind::Json,
        FlowKind::Xml,
        FlowKind::Doc,
        FlowKind::Binary,
        FlowKind::Other,
    ];

    /// The name `kind:` takes, and the Kind column shows.
    pub fn name(self) -> &'static str {
        match self {
            FlowKind::Html => "html",
            FlowKind::Script => "script",
            FlowKind::Css => "css",
            FlowKind::Image => "image",
            FlowKind::Font => "font",
            FlowKind::Media => "media",
            FlowKind::Json => "json",
            FlowKind::Xml => "xml",
            FlowKind::Doc => "doc",
            FlowKind::Binary => "binary",
            FlowKind::Other => "other",
        }
    }

    /// The kind called `name` (ignoring case).
    pub fn from_name(name: &str) -> Option<FlowKind> {
        FlowKind::ALL
            .into_iter()
            .find(|k| k.name().eq_ignore_ascii_case(name))
    }
}

/// The kind a content type's essence (lower case, no parameters) names;
/// `None` when it says nothing (missing or `application/octet-stream`).
fn kind_of_mime(mime: &str) -> Option<FlowKind> {
    const SCRIPT: [&str; 6] = [
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "text/ecmascript",
        "application/x-ecmascript",
    ];
    const FONT: [&str; 6] = [
        "application/font-woff",
        "application/font-woff2",
        "application/x-font-woff",
        "application/x-font-ttf",
        "application/x-font-otf",
        "application/vnd.ms-fontobject",
    ];
    const MEDIA: [&str; 4] = [
        "application/vnd.apple.mpegurl",
        "application/x-mpegurl",
        "application/dash+xml",
        "application/ogg",
    ];
    const BINARY: [&str; 12] = [
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-protobuf",
        "application/protobuf",
        "application/grpc",
        "application/wasm",
        "application/pdf",
        "application/vnd.android.package-archive",
        "application/x-bzip2",
        "application/x-7z-compressed",
    ];
    let (top, sub) = mime.split_once('/').unwrap_or((mime, ""));
    Some(match mime {
        "" | "application/octet-stream" => return None,
        "text/html" | "application/xhtml+xml" => FlowKind::Html,
        "text/css" => FlowKind::Css,
        "application/json" | "text/json" => FlowKind::Json,
        "application/xml" | "text/xml" => FlowKind::Xml,
        "application/x-www-form-urlencoded" => FlowKind::Doc,
        m if SCRIPT.contains(&m) => FlowKind::Script,
        m if FONT.contains(&m) || top == "font" => FlowKind::Font,
        m if MEDIA.contains(&m) || top == "audio" || top == "video" => FlowKind::Media,
        _ if top == "image" => FlowKind::Image,
        m if BINARY.contains(&m) => FlowKind::Binary,
        _ if sub.ends_with("+json") => FlowKind::Json,
        _ if sub.ends_with("+xml") => FlowKind::Xml,
        _ if top == "text" => FlowKind::Doc,
        _ => FlowKind::Other,
    })
}

/// The kind a file extension (lower case) names.
fn kind_of_extension(ext: &str) -> Option<FlowKind> {
    Some(match ext {
        "html" | "htm" | "xhtml" => FlowKind::Html,
        "js" | "mjs" | "cjs" => FlowKind::Script,
        "css" => FlowKind::Css,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" | "bmp" | "avif" | "heic" => {
            FlowKind::Image
        }
        "woff" | "woff2" | "ttf" | "otf" | "eot" => FlowKind::Font,
        "mp4" | "webm" | "mp3" | "m4a" | "aac" | "ogg" | "wav" | "mov" | "m3u8" | "mpd" => {
            FlowKind::Media
        }
        "json" => FlowKind::Json,
        "xml" => FlowKind::Xml,
        "txt" | "csv" | "md" => FlowKind::Doc,
        "zip" | "gz" | "apk" | "wasm" | "bin" | "pdf" | "tar" => FlowKind::Binary,
        _ => return None,
    })
}

/// The extension of a path's last segment (before `?` and `#`), lower case.
fn extension(path: &str) -> Option<String> {
    let end = path.find(['?', '#']).unwrap_or(path.len());
    let path = path.get(..end)?;
    let name = path.rsplit('/').next()?;
    let (_, ext) = name.rsplit_once('.')?;
    (!ext.is_empty() && ext.len() <= 8).then(|| ext.to_ascii_lowercase())
}

/// What kind of file a request's path names, from its extension alone
/// (ignoring case; the query and fragment don't count): what is known
/// before the response. `None` when the path has no known extension.
pub fn request_kind(path: &str) -> Option<FlowKind> {
    extension(path).and_then(|e| kind_of_extension(&e))
}

/// What kind of file a flow's response is: from its content type (the
/// essence, parameters ignored), or from the path's extension when the
/// type is missing or `application/octet-stream`.
pub fn flow_kind(s: &FlowSummary) -> FlowKind {
    let mime = s
        .content_type
        .as_deref()
        .and_then(|t| t.split(';').next())
        .map(|t| t.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if let Some(kind) = kind_of_mime(&mime) {
        return kind;
    }
    if let Some(kind) = extension(&s.path).and_then(|e| kind_of_extension(&e)) {
        return kind;
    }
    if mime == "application/octet-stream" {
        FlowKind::Binary
    } else {
        FlowKind::Other
    }
}

/// One plain keyed token as the Filters panel reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowToken {
    pub negated: bool,
    /// The key, lower case.
    pub key: String,
    /// The value as typed, without quotes.
    pub value: String,
}

/// `raw` (one token of `query_tokens`) read the way the parser reads it:
/// `None` unless it is one keyed token that parses.
pub fn flow_token(raw: &str) -> Option<FlowToken> {
    let [tok] = tokenize(raw).try_into().ok()?;
    if tok.unterminated {
        return None;
    }
    let Ok(Some(Condition { negated, test })) = parse_token(&tok) else {
        return None;
    };
    if matches!(test, Test::Url(_)) {
        return None;
    }
    let text = if negated {
        tok.text.get(1..)?
    } else {
        tok.text.as_str()
    };
    let (key, value) = text.split_once(':')?;
    Some(FlowToken {
        negated,
        key: key.to_ascii_lowercase(),
        value: value.to_string(),
    })
}

/// A parsed traffic filter. `Default` matches every flow.
#[derive(Debug, Clone, Default)]
pub struct FlowQuery {
    conditions: Vec<Condition>,
}

#[derive(Debug, Clone)]
struct Condition {
    negated: bool,
    test: Test,
}

/// Text values are kept in lower case.
#[derive(Debug, Clone)]
enum Test {
    Url(String),
    Host(String),
    Device(String),
    Package(String),
    /// `device:=<name>`: the whole name, ignoring case.
    DeviceIs(String),
    /// `package:=<name>`: the whole app name (`unknown` when not known).
    PackageIs(String),
    Type(String),
    Path(String),
    /// Any of these methods; `other` is any method not in
    /// [`COMMON_METHODS`].
    Methods(Vec<String>),
    Status(u16),
    /// The status class: 1 to 5 (`4xx`).
    Class(u16),
    NoStatus,
    Kinds(Vec<FlowKind>),
    ResSize(Cmp, u64),
    ReqSize(Cmp, u64),
    DurationMs(Cmp, u64),
    /// Started at or after this local time ([`crate::parse_log_time_ms`]).
    After(u64),
    /// Started at or before this local time.
    Before(u64),
    Scheme(String),
    Proto(Proto),
    Error,
    TlsRejected,
    Tunnel,
    /// `tunnel:plain`: a CONNECT row that neither failed nor was rejected.
    PlainTunnel,
    Edited,
    /// `edited:hand`: the owner changed a side in Intercept.
    EditedByHand,
    /// `edited:rules`: a Match & Replace rule (or Remove HSTS) changed a
    /// side.
    EditedByRules,
    Sent,
    WebSocket,
    /// Text in the body or headers; decided by [`ContentQuery`].
    Content(ContentTest),
    /// `is:finding` (`None`: any kind) or `finding:<kind-id>`; decided by
    /// the [`FlowFacts`] source (a flow not checked yet has none).
    Finding(Option<&'static str>),
}

/// Which message a content key looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Both,
    Req,
    Res,
}

/// What a content key looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Body,
    Header,
    /// Headers and body (`req:`, `res:`).
    Any,
}

/// One content key (`body:`, `header:`, `req:`, `res:`); `text` is lower
/// case.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ContentTest {
    scope: Scope,
    part: Part,
    text: String,
}

/// The most of a body that content keys read.
pub const MAX_SEARCH_BYTES: usize = crate::analysis::ANALYSIS_BODY;

/// A body as the content keys see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyText<'a> {
    /// No body.
    Empty,
    Text(&'a str),
    /// A body that can't be read (not collected whole, an encoding other
    /// than gzip or deflate, or damaged): it never matches.
    Unsearchable,
}

/// The messages of one flow, as the content keys read them.
#[derive(Debug, Clone, Copy)]
pub struct FlowContent<'a> {
    pub req_headers: &'a [Header],
    pub res_headers: &'a [Header],
    pub req_body: BodyText<'a>,
    pub res_body: BodyText<'a>,
}

/// A kind of finding a flow has: its id (`FindingKind::id`, what
/// `finding:` takes). See `FindingsSnapshot::tags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FindingTag(pub &'static str);

/// What the table knows about a flow beyond its summary.
pub trait FlowFacts {
    /// Whether the flow's content passes the query's content conditions;
    /// `None` when not known (yet).
    fn content_match(&self, _id: FlowId) -> Option<bool> {
        None
    }
    /// The kinds of finding the flow has (each once); `None` when it has
    /// none or wasn't checked (yet). Never `technology`.
    fn findings(&self, _id: FlowId) -> Option<&[FindingTag]> {
        None
    }
    /// Whether the flow shows a technology (`finding:technology`; it never
    /// counts for `is:finding`).
    fn technology(&self, _id: FlowId) -> bool {
        false
    }
}

/// Knows nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoFacts;

impl FlowFacts for NoFacts {}

/// The content conditions of a [`FlowQuery`].
#[derive(Debug, Clone)]
pub struct ContentQuery {
    conditions: Vec<(bool, ContentTest)>,
}

impl ContentQuery {
    /// Whether the content passes every content condition. A condition
    /// whose answer hangs on an unsearchable body fails, negated or not.
    pub fn matches(&self, c: &FlowContent<'_>) -> bool {
        self.conditions
            .iter()
            .all(|(negated, t)| t.eval(c).is_some_and(|found| found != *negated))
    }

    /// Whether a condition looks at a body of the request (`.0`) or the
    /// response (`.1`): `body:`, `req:`, `res:`, but not `header:`.
    pub fn body_sides(&self) -> (bool, bool) {
        self.conditions
            .iter()
            .filter(|(_, t)| t.part != Part::Header)
            .fold((false, false), |(rq, rs), (_, t)| {
                (rq || t.scope != Scope::Res, rs || t.scope != Scope::Req)
            })
    }

    /// Only the `header:` conditions (what the head decides), if any.
    pub fn headers_only(&self) -> Option<ContentQuery> {
        let conditions: Vec<_> = self
            .conditions
            .iter()
            .filter(|(_, t)| t.part == Part::Header)
            .cloned()
            .collect();
        (!conditions.is_empty()).then_some(ContentQuery { conditions })
    }

    /// Which messages the conditions look at: `(request, response)`.
    pub fn sides(&self) -> (bool, bool) {
        self.conditions
            .iter()
            .fold((false, false), |(rq, rs), (_, t)| {
                (rq || t.scope != Scope::Res, rs || t.scope != Scope::Req)
            })
    }
}

/// Whether any header line (`name: value` or `name:value`) holds `lower`.
fn headers_hold(headers: &[Header], lower: &str) -> bool {
    headers.iter().any(|h| {
        let value = String::from_utf8_lossy(&h.value).to_lowercase();
        let name = h.name.to_lowercase();
        format!("{name}: {value}").contains(lower) || format!("{name}:{value}").contains(lower)
    })
}

impl ContentTest {
    /// `Some(found)`, or `None` when it is not known because a body it
    /// needs can't be read (and nothing else found the text).
    fn eval(&self, c: &FlowContent<'_>) -> Option<bool> {
        let req = self.scope != Scope::Res;
        let res = self.scope != Scope::Req;
        let mut unknown = false;
        if self.part != Part::Body
            && ((req && headers_hold(c.req_headers, &self.text))
                || (res && headers_hold(c.res_headers, &self.text)))
        {
            return Some(true);
        }
        if self.part != Part::Header {
            let bodies = [(req, c.req_body), (res, c.res_body)];
            for (looked_at, body) in bodies {
                if !looked_at {
                    continue;
                }
                match body {
                    BodyText::Empty => {}
                    BodyText::Text(t) if contains(t, &self.text) => return Some(true),
                    BodyText::Text(_) => {}
                    BodyText::Unsearchable => unknown = true,
                }
            }
        }
        (!unknown).then_some(false)
    }
}

/// A comparison of `size:`, `reqsize:` and `duration:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmp {
    Lt,
    Le,
    Eq,
    Ge,
    Gt,
}

impl Cmp {
    fn holds(self, value: u64, bound: u64) -> bool {
        match self {
            Cmp::Lt => value < bound,
            Cmp::Le => value <= bound,
            Cmp::Eq => value == bound,
            Cmp::Ge => value >= bound,
            Cmp::Gt => value > bound,
        }
    }
}

/// What `proto:` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    H1,
    H2,
    Quic,
    Ws,
}

const KEYS: [&str; 23] = [
    "host", "path", "method", "status", "kind", "size", "reqsize", "duration", "after", "before",
    "scheme", "proto", "device", "package", "type", "is", "edited", "tunnel", "body", "header",
    "req", "res", "finding",
];
/// The keys the filter knows (for its help).
pub const FLOW_QUERY_KEYS: [&str; 23] = KEYS;
/// What `edited:` takes.
pub const FLOW_EDITED_VALUES: [&str; 3] = ["hand", "rules", "any"];
/// What `is:` takes.
pub const FLOW_IS_VALUES: [&str; 7] = [
    "error",
    "tls-rejected",
    "tunnel",
    "edited",
    "sent",
    "websocket",
    "finding",
];

/// Whether `s` is a WebSocket: an upgrade recorded as `ws` or `wss`
/// (opened, refused or failed), or a flow that carried messages.
pub fn is_websocket(s: &FlowSummary) -> bool {
    s.scheme.eq_ignore_ascii_case("ws") || s.scheme.eq_ignore_ascii_case("wss") || s.ws_messages > 0
}

/// Whether `s` is a CONNECT tunnel whose TLS was decrypted: it ended
/// normally and is not a raw (uninspected) tunnel. A rejected (`TlsRejected`), refused
/// or failed (`Error`), still open (`Pending`) or raw (scheme `tunnel`)
/// CONNECT is never one: those rows are the only record of what happened.
fn is_decrypted_tunnel(s: &FlowSummary) -> bool {
    s.method.eq_ignore_ascii_case("connect")
        && s.state == FlowState::Complete
        && s.transport == Transport::Tcp
        && !s.scheme.eq_ignore_ascii_case("tunnel")
}

/// Whether `s` is a plain CONNECT tunnel (`tunnel:plain`): a CONNECT row
/// that neither failed (`Error`) nor was rejected (`TlsRejected`). Hiding
/// these never hides a pinning failure or a refused connection.
fn is_plain_tunnel(s: &FlowSummary) -> bool {
    s.method.eq_ignore_ascii_case("connect")
        && !matches!(s.state, FlowState::Error(_) | FlowState::TlsRejected)
}

/// The filter's help, made from its keys: `(example, what it does)`, one
/// pair per key, then plain words, negation and quotes.
pub fn flow_query_help() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = KEYS
        .iter()
        .map(|&key| {
            let (example, what) = match key {
                "host" => ("host:api.example.com".to_string(), "text in the host"),
                "path" => ("path:/api/".into(), "text in the path"),
                "method" => (
                    "method:POST  method:get,put  method:other".into(),
                    "the request method, any of a list; other: not GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS or CONNECT",
                ),
                "status" => (
                    "status:404  status:4xx  status:none".into(),
                    "a status code, a class of them, or no response",
                ),
                "kind" => (
                    format!(
                        "kind:image  kind:{}",
                        FlowKind::ALL.map(FlowKind::name).join(",")
                    ),
                    "the kind of file, any of a list (from the content type, else the extension)",
                ),
                "size" => (
                    "size:>100k  size:<=2mb".into(),
                    "the response size: > >= < <= = with b, k(b) or m(b)",
                ),
                "reqsize" => ("reqsize:>1k".into(), "the request size, the same way"),
                "duration" => (
                    "duration:>500  duration:<2s".into(),
                    "how long it took, in ms or s",
                ),
                "after" => (
                    "after:\"12-16 10:00:05\"".into(),
                    "started at or after a time on this computer, MM-DD HH:MM:SS with .mmm if you like (quote it)",
                ),
                "before" => (
                    "before:\"12-16 10:00:15.500\"".into(),
                    "started at or before a time on this computer, the same way",
                ),
                "scheme" => (
                    "scheme:http".into(),
                    "http, https, ws, wss or tunnel (relayed without being inspected)",
                ),
                "proto" => (
                    "proto:h2".into(),
                    "h1 (HTTP/1.1), h2 (HTTP/2), quic or ws (a WebSocket)",
                ),
                "device" => (
                    "device:Pixel  device:=Pixel".into(),
                    "text in the device's name; with = the whole name",
                ),
                "package" => (
                    "package:com.example  package:=com.example.app".into(),
                    "text in the app's name (inferred: a best guess, unless the app's redirect sent it; unknown when not known); with = the whole name",
                ),
                "type" => ("type:json".into(), "text in the response's content type"),
                "is" => (
                    FLOW_IS_VALUES
                        .iter()
                        .map(|v| format!("is:{v}"))
                        .collect::<Vec<_>>()
                        .join("  "),
                    "failed in the proxy or upstream; the app refused the proxy's certificate; a CONNECT tunnel that was decrypted (its requests are rows of their own); changed by a rule or by hand; sent by you from the Repeater or the Intruder; a WebSocket; has a passive finding",
                ),
                "edited" => (
                    FLOW_EDITED_VALUES
                        .iter()
                        .map(|v| format!("edited:{v}"))
                        .collect::<Vec<_>>()
                        .join("  "),
                    "changed by you in Intercept, by a Match & Replace rule (or Remove HSTS), or either",
                ),
                "tunnel" => (
                    "-tunnel:plain".into(),
                    "a CONNECT that neither failed nor was rejected (-method:connect, the Traffic tab's default, hides every CONNECT)",
                ),
                "finding" => (
                    "finding:token-in-url  finding:cleartext".into(),
                    "has a passive finding of this kind (see the Findings view for the kinds)",
                ),
                "body" => (
                    "body:\"access_token\"".into(),
                    "text in either body (first 1 MiB, gzip and deflate decoded); a body that can't be read never matches",
                ),
                "header" => (
                    "header:\"set-cookie: sid\"".into(),
                    "text in a header line, as name: value, of either message",
                ),
                "req" => ("req:token".into(), "text in the request's headers or body"),
                "res" => ("res:token".into(), "text in the response's headers or body"),
                other => (format!("{other}:"), "a key"),
            };
            (example, what.to_string())
        })
        .collect();
    out.push(("word".into(), "text anywhere in the URL".into()));
    out.push((
        "-host:google.com".into(),
        "a leading - leaves matching flows out (any token)".into(),
    ));
    out.push((
        "type:\"text/html\"".into(),
        "quotes keep spaces in a value".into(),
    ));
    out
}

impl FlowQuery {
    /// Parses `text` (at most [`MAX_QUERY_CHARS`] characters).
    pub fn parse(text: &str) -> (FlowQuery, Vec<QueryError>) {
        let mut errors = vec![];
        if text.chars().count() > MAX_QUERY_CHARS {
            errors.push(QueryError {
                token: text.chars().take(20).collect::<String>() + "...",
                reason: format!("query is longer than {MAX_QUERY_CHARS} characters"),
            });
            return (FlowQuery::default(), errors);
        }
        let mut conditions = vec![];
        for tok in tokenize(text) {
            if tok.unterminated {
                errors.push(QueryError {
                    token: tok.raw,
                    reason: "unbalanced quote".into(),
                });
                continue;
            }
            match parse_token(&tok) {
                Ok(Some(c)) => conditions.push(c),
                Ok(None) => {}
                Err(reason) => errors.push(QueryError {
                    token: tok.raw,
                    reason,
                }),
            }
        }
        (FlowQuery { conditions }, errors)
    }

    /// Whether the query has no usable condition (everything matches).
    pub fn is_empty(&self) -> bool {
        self.conditions.is_empty()
    }

    /// Whether a condition looks at the connection's app (`package:`,
    /// also negated).
    pub fn names_package(&self) -> bool {
        self.conditions
            .iter()
            .any(|c| matches!(c.test, Test::Package(_) | Test::PackageIs(_)))
    }

    /// Whether a condition looks at the flow's findings (`is:finding`,
    /// `finding:`, also negated).
    pub fn names_findings(&self) -> bool {
        self.conditions
            .iter()
            .any(|c| matches!(c.test, Test::Finding(_)))
    }

    /// Whether `s` passes every condition except the content ones, which
    /// are left out. Finding conditions count the flow as having none.
    pub fn matches_meta(&self, s: &FlowSummary) -> bool {
        self.meta_with(s, &NoFacts)
    }

    /// The conditions but the content ones, findings decided by `facts`.
    fn meta_with(&self, s: &FlowSummary, facts: &dyn FlowFacts) -> bool {
        self.conditions
            .iter()
            .filter(|c| !matches!(c.test, Test::Content(_)))
            .all(|c| c.test.holds_with(s, facts) != c.negated)
    }

    /// The content conditions (`body:`, `header:`, `req:`, `res:`), when
    /// there are any.
    pub fn content(&self) -> Option<ContentQuery> {
        let conditions: Vec<(bool, ContentTest)> = self
            .conditions
            .iter()
            .filter_map(|c| match &c.test {
                Test::Content(t) => Some((c.negated, t.clone())),
                _ => None,
            })
            .collect();
        (!conditions.is_empty()).then_some(ContentQuery { conditions })
    }

    /// Whether `s` passes every condition; the content ones are decided
    /// by `facts`, and a row whose content is not known is hidden.
    pub fn matches_with(&self, s: &FlowSummary, facts: &dyn FlowFacts) -> bool {
        self.meta_with(s, facts)
            && (self.content().is_none() || facts.content_match(s.id) == Some(true))
    }

    /// Whether `s` passes every condition, content ones counting as not
    /// known (so a query with one hides every row).
    pub fn matches(&self, s: &FlowSummary) -> bool {
        self.matches_with(s, &NoFacts)
    }
}

/// Whether `field` contains `lower` (already lower case), ignoring case.
fn contains(field: &str, lower: &str) -> bool {
    field.to_lowercase().contains(lower)
}

impl Test {
    /// [`holds`](Self::holds), with findings from `facts`.
    fn holds_with(&self, s: &FlowSummary, facts: &dyn FlowFacts) -> bool {
        match self {
            Test::Finding(kind) => {
                let tags = facts.findings(s.id).unwrap_or_default();
                match kind {
                    None => !tags.is_empty(),
                    Some(k) if *k == FindingKind::Technology.id() => facts.technology(s.id),
                    Some(k) => tags.iter().any(|t| t.0 == *k),
                }
            }
            other => other.holds(s),
        }
    }

    fn holds(&self, s: &FlowSummary) -> bool {
        match self {
            Test::Url(v) => contains(&s.url(), v),
            Test::Host(v) => contains(&s.host, v),
            Test::Device(v) => contains(&s.device, v),
            Test::Package(v) => contains(s.package_label(), v),
            Test::DeviceIs(v) => s.device.to_lowercase() == *v,
            Test::PackageIs(v) => s.package_label().to_lowercase() == *v,
            Test::Type(v) => s.content_type.as_deref().is_some_and(|t| contains(t, v)),
            Test::Path(v) => contains(&s.path, v),
            Test::Methods(list) => {
                let m = s.method.to_lowercase();
                list.iter()
                    .any(|v| *v == m || (v == "other" && !COMMON_METHODS.contains(&m.as_str())))
            }
            Test::Status(code) => s.status == Some(*code),
            Test::Class(class) => s.status.is_some_and(|st| st / 100 == *class),
            Test::NoStatus => s.status.is_none(),
            Test::Kinds(kinds) => kinds.contains(&flow_kind(s)),
            Test::ResSize(cmp, n) => cmp.holds(s.res_size, *n),
            Test::ReqSize(cmp, n) => cmp.holds(s.req_size, *n),
            Test::DurationMs(cmp, n) => s.duration_ms.is_some_and(|d| cmp.holds(d, *n)),
            Test::After(from) => crate::timeline::local_log_ms(s.started) >= *from,
            Test::Before(to) => crate::timeline::local_log_ms(s.started) <= *to,
            Test::Scheme(v) => s.scheme.eq_ignore_ascii_case(v),
            Test::Proto(Proto::Ws) => is_websocket(s),
            Test::Proto(p) => match (s.transport, s.protocol) {
                (Transport::Udp, _) => *p == Proto::Quic,
                (_, Some(Protocol::Http2)) => *p == Proto::H2,
                (_, Some(Protocol::Http1)) => *p == Proto::H1,
                (_, None) => false,
            },
            Test::Error => matches!(s.state, FlowState::Error(_)),
            Test::TlsRejected => s.state == FlowState::TlsRejected,
            Test::Tunnel => is_decrypted_tunnel(s),
            Test::PlainTunnel => is_plain_tunnel(s),
            Test::Edited => s.req_edit.is_edited() || s.res_edit.is_edited(),
            Test::EditedByHand => s.req_edit.hand || s.res_edit.hand,
            Test::EditedByRules => s.req_edit.rules || s.res_edit.rules,
            Test::Sent => s.origin != Origin::Device,
            Test::WebSocket => is_websocket(s),
            // Decided on the content or the findings, never on the summary.
            Test::Content(_) | Test::Finding(_) => false,
        }
    }
}

fn parse_token(tok: &Token) -> Result<Option<Condition>, String> {
    let mut negated = false;
    let mut text = tok.text.as_str();
    let mut colon = tok.colon;
    if let Some(rest) = text.strip_prefix('-')
        && !rest.is_empty()
    {
        negated = true;
        text = rest;
        colon = colon.map(|c| c.saturating_sub(1));
    }
    // A keyed token has a known key before the first unquoted colon;
    // anything else (a URL with its `https:`) is a bare word.
    if let Some(c) = colon
        && let (Some(key), Some(value)) = (text.get(..c), text.get(c + 1..))
    {
        let key = key.to_ascii_lowercase();
        if KEYS.contains(&key.as_str()) {
            if value.is_empty() {
                return Err(format!("{key}: needs a value"));
            }
            let test = keyed(&key, value)?;
            return Ok(Some(Condition { negated, test }));
        }
    }
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(Condition {
        negated,
        test: Test::Url(text.to_lowercase()),
    }))
}

const STATUS_HELP: &str = "status is a code (404) or a class (4xx)";

fn parse_status(v: &str) -> Result<Test, String> {
    let b = v.as_bytes();
    if b.len() == 3 && b[0].is_ascii_digit() && b[1..].eq_ignore_ascii_case(b"xx") {
        let class = u16::from(b[0] - b'0');
        return if (1..=5).contains(&class) {
            Ok(Test::Class(class))
        } else {
            Err(STATUS_HELP.into())
        };
    }
    match v.parse::<u16>() {
        Ok(code) if (100..=999).contains(&code) && v.len() == 3 => Ok(Test::Status(code)),
        _ => Err(STATUS_HELP.into()),
    }
}

/// The items of a comma list; an empty item is an error (`why`).
fn list<'a>(value: &'a str, why: &str) -> Result<Vec<&'a str>, String> {
    let items: Vec<&str> = value.split(',').collect();
    if items.iter().any(|i| i.is_empty()) {
        return Err(why.to_string());
    }
    Ok(items)
}

fn kind_help() -> String {
    format!(
        "kind is one or more of {} (comma-separated)",
        FlowKind::ALL.map(FlowKind::name).join(", ")
    )
}

/// The largest amount `size:` and `duration:` take (in bytes or ms, after
/// the unit).
const MAX_AMOUNT: f64 = 1e15;

/// A comparison and an amount: `>=1.5m`. `units` maps a lower-case unit
/// (the empty one is the default) to its multiplier.
fn parse_amount(value: &str, units: &[(&str, u64)], help: &str) -> Result<(Cmp, u64), String> {
    let (cmp, rest) = [
        (">=", Cmp::Ge),
        ("<=", Cmp::Le),
        (">", Cmp::Gt),
        ("<", Cmp::Lt),
        ("=", Cmp::Eq),
    ]
    .into_iter()
    .find_map(|(p, c)| value.strip_prefix(p).map(|r| (c, r)))
    .unwrap_or((Cmp::Eq, value));
    let digits = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    let (number, unit) = rest.split_at(digits);
    // Digits, with at most one point that has digits on both sides.
    let ok_number = match number.split_once('.') {
        None => !number.is_empty(),
        Some((a, b)) => !a.is_empty() && !b.is_empty() && !b.contains('.'),
    };
    let unit = unit.to_ascii_lowercase();
    let mult = units.iter().find(|(u, _)| *u == unit).map(|(_, m)| *m);
    match (ok_number, mult, number.parse::<f64>()) {
        (true, Some(mult), Ok(n)) if n * mult as f64 <= MAX_AMOUNT => {
            Ok((cmp, (n * mult as f64).round() as u64))
        }
        _ => Err(help.to_string()),
    }
}

const SIZE_UNITS: [(&str, u64); 6] = [
    ("", 1),
    ("b", 1),
    ("k", 1024),
    ("kb", 1024),
    ("m", 1024 * 1024),
    ("mb", 1024 * 1024),
];
const DURATION_UNITS: [(&str, u64); 3] = [("", 1), ("ms", 1), ("s", 1000)];

fn keyed(key: &str, value: &str) -> Result<Test, String> {
    let lower = value.to_lowercase();
    const SIZE_HELP: &str = "a size is like >100k, <=2mb or 512 (units b, k, kb, m, mb)";
    Ok(match key {
        "host" => Test::Host(lower),
        "path" => Test::Path(lower),
        "device" => match lower.strip_prefix('=') {
            Some(name) => Test::DeviceIs(name.to_string()),
            None => Test::Device(lower),
        },
        "package" => match lower.strip_prefix('=') {
            Some(name) => Test::PackageIs(name.to_string()),
            None => Test::Package(lower),
        },
        "type" => Test::Type(lower),
        "body" | "header" | "req" | "res" => Test::Content(ContentTest {
            scope: match key {
                "req" => Scope::Req,
                "res" => Scope::Res,
                _ => Scope::Both,
            },
            part: match key {
                "body" => Part::Body,
                "header" => Part::Header,
                _ => Part::Any,
            },
            text: lower,
        }),
        "method" => Test::Methods(
            list(
                &lower,
                "method is a method or a comma-separated list of them",
            )?
            .into_iter()
            .map(str::to_string)
            .collect(),
        ),
        "status" if lower == "none" => Test::NoStatus,
        "status" => parse_status(value)?,
        "kind" => Test::Kinds(
            list(&lower, &kind_help())?
                .into_iter()
                .map(|k| FlowKind::from_name(k).ok_or_else(kind_help))
                .collect::<Result<_, _>>()?,
        ),
        "size" => {
            let (cmp, n) = parse_amount(value, &SIZE_UNITS, SIZE_HELP)?;
            Test::ResSize(cmp, n)
        }
        "reqsize" => {
            let (cmp, n) = parse_amount(value, &SIZE_UNITS, SIZE_HELP)?;
            Test::ReqSize(cmp, n)
        }
        "duration" => {
            let (cmp, n) = parse_amount(
                value,
                &DURATION_UNITS,
                "a duration is like >500, >=500ms or <2s",
            )?;
            Test::DurationMs(cmp, n)
        }
        "after" => Test::After(parse_query_time_ms(value).ok_or(TIME_HELP)?),
        "before" => Test::Before(parse_query_time_ms(value).ok_or(TIME_HELP)?),
        "scheme" => match lower.as_str() {
            "http" | "https" | "ws" | "wss" | "tunnel" => Test::Scheme(lower),
            _ => return Err("scheme is http, https, ws, wss or tunnel".into()),
        },
        "proto" => Test::Proto(match lower.as_str() {
            "h1" => Proto::H1,
            "h2" => Proto::H2,
            "quic" => Proto::Quic,
            "ws" => Proto::Ws,
            _ => return Err("proto is h1, h2, quic or ws".into()),
        }),
        "is" => match lower.as_str() {
            "error" => Test::Error,
            "tls-rejected" => Test::TlsRejected,
            "tunnel" => Test::Tunnel,
            "edited" => Test::Edited,
            "sent" => Test::Sent,
            "websocket" => Test::WebSocket,
            "finding" => Test::Finding(None),
            _ => return Err(format!("is: is one of {}", FLOW_IS_VALUES.join(", "))),
        },
        "tunnel" => match lower.as_str() {
            "plain" => Test::PlainTunnel,
            _ => return Err("tunnel is plain".into()),
        },
        "edited" => match lower.as_str() {
            "hand" => Test::EditedByHand,
            "rules" => Test::EditedByRules,
            "any" => Test::Edited,
            _ => return Err(format!("edited is {}", FLOW_EDITED_VALUES.join(", "))),
        },
        "finding" => match FindingKind::from_id(&lower) {
            Some(kind) => Test::Finding(Some(kind.id())),
            None => {
                return Err(format!(
                    "finding is one of {}",
                    FindingKind::ALL.map(FindingKind::id).join(", ")
                ));
            }
        },
        _ => return Err("unknown key".into()),
    })
}

/// A traffic table column to sort by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SortKey {
    Time,
    Device,
    Package,
    Method,
    Host,
    Path,
    Status,
    Type,
    ReqSize,
    ResSize,
    Duration,
    /// The most severe finding. Summaries don't hold findings: the caller
    /// sorts by them, and here every flow compares equal.
    Findings,
    /// Changed in Intercept: unedited, by rules only, by hand.
    Edited,
}

/// Compares text ignoring case, without allocating.
fn cmp_text(a: &str, b: &str) -> Ordering {
    a.chars()
        .flat_map(char::to_lowercase)
        .cmp(b.chars().flat_map(char::to_lowercase))
}

/// `None` first, then text ignoring case.
fn cmp_opt_text(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => cmp_text(a, b),
        _ => a.is_some().cmp(&b.is_some()),
    }
}

fn cmp_by(key: SortKey, a: &FlowSummary, b: &FlowSummary) -> Ordering {
    match key {
        SortKey::Time => a.started.cmp(&b.started),
        SortKey::Device => cmp_text(&a.device, &b.device),
        SortKey::Package => cmp_opt_text(a.package.as_deref(), b.package.as_deref()),
        SortKey::Method => cmp_text(&a.method, &b.method),
        SortKey::Host => cmp_text(&a.host, &b.host),
        SortKey::Path => cmp_text(&a.path, &b.path),
        SortKey::Status => a.status.cmp(&b.status),
        SortKey::Type => cmp_opt_text(a.content_type.as_deref(), b.content_type.as_deref()),
        SortKey::ReqSize => a.req_size.cmp(&b.req_size),
        SortKey::ResSize => a.res_size.cmp(&b.res_size),
        SortKey::Duration => a.duration_ms.cmp(&b.duration_ms),
        SortKey::Findings => Ordering::Equal,
        SortKey::Edited => edit_rank(a).cmp(&edit_rank(b)),
    }
}

/// How a flow was changed, for sorting: 0 unedited, 1 by rules only, 2 by
/// hand.
fn edit_rank(s: &FlowSummary) -> u8 {
    if s.req_edit.hand || s.res_edit.hand {
        2
    } else if s.req_edit.rules || s.res_edit.rules {
        1
    } else {
        0
    }
}

/// Sorts `rows` by `key` (descending when `desc`), stable: rows with equal
/// keys keep their order in both directions. Text compares ignoring case;
/// a missing value (no package, status, type or duration yet) sorts first
/// ascending.
pub fn sort_flows(rows: &mut [FlowSummary], key: SortKey, desc: bool) {
    if desc {
        rows.sort_by(|a, b| cmp_by(key, b, a));
    } else {
        rows.sort_by(|a, b| cmp_by(key, a, b));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_is_value_parses() {
        for v in FLOW_IS_VALUES {
            let (_, errors) = FlowQuery::parse(&format!("is:{v}"));
            assert!(errors.is_empty(), "is:{v}");
        }
    }

    #[test]
    fn help_names_every_key_and_is_value() {
        for key in ["body", "header", "req", "res"] {
            assert!(FLOW_QUERY_KEYS.contains(&key), "{key}");
        }
        for v in ["edited", "sent"] {
            assert!(FLOW_IS_VALUES.contains(&v), "{v}");
        }
        let help = flow_query_help();
        let text: String = help.iter().map(|(k, w)| format!("{k} {w}\n")).collect();
        for key in FLOW_QUERY_KEYS {
            assert!(text.contains(&format!("{key}:")), "{key} in {text}");
        }
        for v in FLOW_IS_VALUES {
            assert!(text.contains(&format!("is:{v}")), "is:{v} in {text}");
        }
        assert!(help.iter().all(|(k, w)| !k.is_empty() && !w.is_empty()));
        assert!(text.contains("-"), "negation");
        assert!(text.contains('"'), "quotes");
    }

    #[test]
    fn help_lists_after_and_before() {
        let text: String = flow_query_help()
            .iter()
            .map(|(k, w)| format!("{k} {w}\n"))
            .collect();
        assert!(
            text.contains("after:") && text.contains("before:"),
            "{text}"
        );
        assert!(FLOW_QUERY_KEYS.contains(&"after") && FLOW_QUERY_KEYS.contains(&"before"));
    }

    use super::*;
    use aemu_proxy::{FlowId, FlowState, Protocol, Transport};
    use time::OffsetDateTime;

    fn row(id: u64, host: &str, method: &str, status: Option<u16>) -> FlowSummary {
        FlowSummary {
            id: FlowId(id),
            seq: id,
            conn: 1,
            started: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(id as i64),
            device: "Pixel".into(),
            package: None,
            method: method.into(),
            scheme: "https".into(),
            host: host.into(),
            path: "/v1/items?q=Shoes".into(),
            status,
            content_type: Some("application/json".into()),
            req_size: 10,
            res_size: 20,
            duration_ms: Some(30),
            state: FlowState::Complete,
            transport: Transport::Tcp,
            protocol: Some(Protocol::Http1),
            origin: aemu_proxy::Origin::Device,
            req_edit: aemu_proxy::EditMark::default(),
            res_edit: aemu_proxy::EditMark::default(),
            app_source: aemu_proxy::AppSource::Inferred,
            ws_messages: 0,
        }
    }

    fn q(text: &str) -> FlowQuery {
        let (q, errors) = FlowQuery::parse(text);
        assert!(errors.is_empty(), "{text}: {errors:?}");
        q
    }

    #[test]
    fn flowquery_host_method_status_class_and_negation() {
        let q = q("host:api.example.com -method:GET status:4xx");
        assert!(q.matches(&row(1, "api.example.com", "POST", Some(404))));
        assert!(q.matches(&row(1, "API.Example.com", "put", Some(499))));
        assert!(
            !q.matches(&row(1, "api.example.com", "GET", Some(404))),
            "negated method"
        );
        assert!(
            !q.matches(&row(1, "api.example.com", "get", Some(404))),
            "method ignores case"
        );
        assert!(!q.matches(&row(1, "api.example.com", "POST", Some(500))));
        assert!(
            !q.matches(&row(1, "api.example.com", "POST", None)),
            "no status yet"
        );
        assert!(!q.matches(&row(1, "cdn.example.org", "POST", Some(404))));
        let exact = super::tests::q("status:404 -host:cdn");
        assert!(exact.matches(&row(1, "a", "GET", Some(404))));
        assert!(!exact.matches(&row(1, "a", "GET", Some(403))));
        assert!(!exact.matches(&row(1, "cdn.a", "GET", Some(404))));
        for bad in [
            "status:4x",
            "status:abc",
            "status:99999",
            "status:",
            "method:",
            "is:nope",
            "status:6xx",
        ] {
            let (_, errors) = FlowQuery::parse(bad);
            assert_eq!(errors.len(), 1, "{bad}");
        }
    }

    #[test]
    fn device_and_package_match_exactly_with_an_equals_sign() {
        let mut r = row(1, "a.test", "GET", Some(200));
        r.device = "Pixel 7".into();
        r.package = Some("com.example.app.debug".into());
        // Plain values stay substrings.
        assert!(q("device:Pixel").matches(&r));
        assert!(q("package:com.example.app").matches(&r));
        // `=` asks for the whole name, ignoring case.
        assert!(!q("device:=Pixel").matches(&r));
        assert!(q("device:\"=pixel 7\"").matches(&r));
        assert!(!q("package:=com.example.app").matches(&r));
        assert!(q("package:=COM.example.app.debug").matches(&r));
        assert!(!q("-package:=com.example.app.debug").matches(&r));
        // unknown: only flows without an app.
        assert!(!q("package:=unknown").matches(&r));
        r.package = None;
        assert!(q("package:=unknown").matches(&r));
        r.package = Some("com.unknown.app".into());
        assert!(!q("package:=unknown").matches(&r));
        assert!(q("package:unknown").matches(&r), "a substring");
    }

    #[test]
    fn method_connect_hides_every_connect_row() {
        for r in [
            connect_row("https", FlowState::Complete),
            connect_row("tunnel", FlowState::Complete),
            connect_row("https", FlowState::Pending),
            connect_row("https", FlowState::TlsRejected),
            connect_row(
                "tunnel",
                FlowState::Error("Tunnel closed without data".into()),
            ),
        ] {
            assert!(!q("-method:connect").matches(&r), "{:?}", r.state);
        }
        assert!(q("-method:connect").matches(&row(2, "a.test", "GET", Some(200))));
    }

    #[test]
    fn flowquery_names_package_only_for_the_package_key() {
        assert!(q("package:com.x").names_package());
        assert!(q("host:a -package:com.x").names_package());
        assert!(!q("host:a path:/package").names_package());
        assert!(!q("package").names_package(), "a word, not the key");
        assert!(!q("").names_package());
    }

    #[test]
    fn flowquery_package_and_device_keys() {
        let mut r = row(1, "a", "GET", Some(200));
        assert!(q("package:unknown").matches(&r), "no package is unknown");
        r.package = Some("com.Example.App".into());
        assert!(q("package:example.app").matches(&r));
        assert!(!q("package:unknown").matches(&r));
        assert!(q("-package:other").matches(&r));
        assert!(q("device:pix").matches(&r));
        assert!(!q("device:emulator-5556").matches(&r));
        assert!(q("type:json").matches(&r));
        assert!(q("type:\"application/json\"").matches(&r));
        r.content_type = None;
        assert!(!q("type:json").matches(&r));
        assert!(q("-type:json").matches(&r));
    }

    #[test]
    fn flowquery_bare_words_match_the_url() {
        let r = row(1, "api.example.com", "GET", Some(200));
        assert!(q("shoes").matches(&r), "query string, any case");
        assert!(
            q("https://api.example.com/v1").matches(&r),
            "a URL with its colon"
        );
        assert!(q("v1 items").matches(&r));
        assert!(!q("v1 boots").matches(&r));
        assert!(!q("-items").matches(&r));
        assert!(q("\"items?q\"").matches(&r));
        assert!(!q("GET").matches(&r), "the method is not part of the URL");
        assert!(q("").matches(&r) && q("   ").is_empty());
    }

    #[test]
    fn flowquery_is_tls_rejected() {
        let mut r = row(1, "a", "CONNECT", None);
        r.state = FlowState::TlsRejected;
        assert!(q("is:tls-rejected").matches(&r));
        assert!(!q("is:error").matches(&r));
        assert!(!q("-is:tls-rejected").matches(&r));
        r.state = FlowState::Error("upstream reset".into());
        assert!(q("is:error").matches(&r));
        assert!(!q("is:tls-rejected").matches(&r));
        r.state = FlowState::Complete;
        assert!(!q("IS:ERROR").matches(&r));
    }

    #[test]
    fn flowquery_overlong_query_is_refused() {
        let text = "a".repeat(MAX_QUERY_CHARS + 1);
        let (query, errors) = FlowQuery::parse(&text);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].reason.contains("500"), "{:?}", errors[0]);
        assert!(query.is_empty());
        let (_, errors) = FlowQuery::parse(&"é".repeat(MAX_QUERY_CHARS));
        assert!(
            errors.is_empty(),
            "500 characters are fine, whatever their bytes"
        );
    }

    #[test]
    fn flowquery_unbalanced_quote_is_an_error_not_a_panic() {
        let (query, errors) = FlowQuery::parse("host:\"api method:GET");
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].reason, "unbalanced quote");
        assert!(query.is_empty());
        for odd in [
            "\"",
            "-",
            "-:",
            ":",
            "host::",
            "-\"\"",
            "status:\u{0}",
            "is:",
            "é:ü",
            "\u{fffd}",
        ] {
            let (query, _) = FlowQuery::parse(odd);
            let _ = query.matches(&row(1, "a", "GET", None));
        }
    }

    #[test]
    fn flowquery_sort_is_stable_per_key() {
        // Pairs of equal keys in every column; ids record the input order.
        let mut rows = Vec::new();
        for i in 0..6u64 {
            let k = i / 2; // 0,0,1,1,2,2
            let mut r = row(
                10 + i,
                &format!("h{k}"),
                ["GET", "POST", "PUT"][k as usize],
                Some(200 + k as u16),
            );
            r.started = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(k as i64);
            r.device = format!("D{k}");
            r.package = (k > 0).then(|| format!("p{k}"));
            r.path = format!("/{k}");
            r.content_type = (k > 0).then(|| format!("t{k}"));
            r.req_size = k;
            r.res_size = k;
            r.duration_ms = (k > 0).then_some(k);
            rows.push(r);
        }
        // Ids 10..15 with keys 0,0,1,1,2,2; 15 comes before 14 in the input.
        let order = [5usize, 2, 0, 4, 3, 1];
        let input: Vec<FlowSummary> = order.iter().map(|&i| rows[i].clone()).collect();
        let keys = [
            SortKey::Time,
            SortKey::Device,
            SortKey::Package,
            SortKey::Method,
            SortKey::Host,
            SortKey::Path,
            SortKey::Status,
            SortKey::Type,
            SortKey::ReqSize,
            SortKey::ResSize,
            SortKey::Duration,
        ];
        for key in keys {
            let mut asc = input.clone();
            sort_flows(&mut asc, key, false);
            let ids: Vec<u64> = asc.iter().map(|r| r.id.0).collect();
            assert_eq!(ids, [10, 11, 12, 13, 15, 14], "{key:?} asc");
            let mut desc = input.clone();
            sort_flows(&mut desc, key, true);
            let ids: Vec<u64> = desc.iter().map(|r| r.id.0).collect();
            assert_eq!(ids, [15, 14, 12, 13, 10, 11], "{key:?} desc");
        }
    }

    fn flow(path: &str, content_type: Option<&str>) -> FlowSummary {
        let mut r = row(1, "cdn.example.com", "GET", Some(200));
        r.path = path.into();
        r.content_type = content_type.map(str::to_string);
        r
    }

    fn errs(text: &str) -> Vec<QueryError> {
        FlowQuery::parse(text).1
    }

    #[test]
    fn flow_kind_from_the_content_type() {
        for (ct, kind) in [
            ("text/html; charset=utf-8", FlowKind::Html),
            ("application/xhtml+xml", FlowKind::Html),
            ("TEXT/HTML", FlowKind::Html),
            ("application/javascript", FlowKind::Script),
            ("text/javascript;charset=UTF-8", FlowKind::Script),
            ("application/x-javascript", FlowKind::Script),
            ("text/css", FlowKind::Css),
            ("image/png", FlowKind::Image),
            ("image/svg+xml", FlowKind::Image),
            ("font/woff2", FlowKind::Font),
            ("application/font-woff", FlowKind::Font),
            ("video/mp4", FlowKind::Media),
            ("audio/mpeg", FlowKind::Media),
            ("application/vnd.apple.mpegurl", FlowKind::Media),
            ("application/json", FlowKind::Json),
            ("application/problem+json", FlowKind::Json),
            ("text/json", FlowKind::Json),
            ("application/xml", FlowKind::Xml),
            ("text/xml", FlowKind::Xml),
            ("application/rss+xml", FlowKind::Xml),
            ("text/plain", FlowKind::Doc),
            ("text/csv", FlowKind::Doc),
            ("application/x-www-form-urlencoded", FlowKind::Doc),
            ("application/zip", FlowKind::Binary),
            ("application/x-protobuf", FlowKind::Binary),
            ("application/grpc", FlowKind::Binary),
            ("application/pdf", FlowKind::Binary),
            ("application/x-unheard-of", FlowKind::Other),
        ] {
            assert_eq!(flow_kind(&flow("/x.js", Some(ct))), kind, "{ct}");
        }
    }

    #[test]
    fn flow_kind_falls_back_to_the_extension() {
        for (path, kind) in [
            ("/index.html", FlowKind::Html),
            ("/a/b.HTM?x=1", FlowKind::Html),
            ("/app.js?v=3#top", FlowKind::Script),
            ("/m.mjs", FlowKind::Script),
            ("/s.css", FlowKind::Css),
            ("/i.png", FlowKind::Image),
            ("/i.jpeg", FlowKind::Image),
            ("/i.webp", FlowKind::Image),
            ("/f.woff2", FlowKind::Font),
            ("/f.ttf", FlowKind::Font),
            ("/v.mp4", FlowKind::Media),
            ("/live.m3u8", FlowKind::Media),
            ("/d.json", FlowKind::Json),
            ("/feed.xml", FlowKind::Xml),
            ("/r.txt", FlowKind::Doc),
            ("/a.zip", FlowKind::Binary),
            ("/no-extension", FlowKind::Other),
            ("/dir.js/file", FlowKind::Other),
            ("/q?file=a.js", FlowKind::Other),
            ("", FlowKind::Other),
        ] {
            assert_eq!(flow_kind(&flow(path, None)), kind, "{path} no type");
        }
        // application/octet-stream is no answer either; without an
        // extension it is binary.
        let octet = Some("application/octet-stream");
        assert_eq!(flow_kind(&flow("/a.css", octet)), FlowKind::Css);
        assert_eq!(flow_kind(&flow("/blob", octet)), FlowKind::Binary);
        // A real type wins over the extension.
        assert_eq!(
            flow_kind(&flow("/a.css", Some("text/html"))),
            FlowKind::Html
        );
        // Every kind has a name that parses back.
        for k in FlowKind::ALL {
            assert_eq!(FlowKind::from_name(k.name()), Some(k));
        }
    }

    #[test]
    fn kind_key_with_lists_and_negation() {
        let js = flow("/app.js", None);
        let html = flow("/", Some("text/html"));
        let png = flow("/i", Some("image/png"));
        assert!(q("kind:script").matches(&js));
        assert!(!q("kind:script").matches(&html));
        assert!(q("kind:html,image").matches(&html));
        assert!(q("KIND:Image,HTML").matches(&png));
        assert!(!q("kind:html,image").matches(&js));
        assert!(q("-kind:image").matches(&js));
        assert!(!q("-kind:image,script").matches(&js));
        for bad in ["kind:pictures", "kind:html,", "kind:,", "kind:html,,css"] {
            let e = errs(bad);
            assert_eq!(e.len(), 1, "{bad}");
            assert!(e[0].reason.contains("html"), "{:?}", e[0]);
        }
        // The rest still applies.
        let (query, e) = FlowQuery::parse("kind:nope host:cdn");
        assert_eq!(e.len(), 1);
        assert!(query.matches(&js));
        let mut other = js.clone();
        other.host = "other".into();
        assert!(!query.matches(&other));
    }

    #[test]
    fn method_key_takes_a_list_and_other() {
        let mut r = flow("/", None);
        assert!(q("method:get,post").matches(&r));
        assert!(!q("-method:get,post").matches(&r));
        assert!(!q("method:other").matches(&r));
        r.method = "PROPFIND".into();
        assert!(q("method:other").matches(&r));
        assert!(!q("-method:other").matches(&r));
        assert!(q("method:propfind").matches(&r));
        r.method = "CONNECT".into();
        assert!(!q("-method:connect").matches(&r));
        assert!(!q("method:other").matches(&r), "CONNECT is a listed method");
        assert_eq!(errs("method:get,").len(), 1);
    }

    #[test]
    fn size_keys_compare_with_units() {
        let mut r = flow("/", None);
        r.res_size = 150 * 1024;
        r.req_size = 2 * 1024 * 1024;
        assert!(q("size:>100k").matches(&r));
        assert!(q("size:>100KB").matches(&r));
        assert!(!q("size:<100k").matches(&r));
        assert!(q("size:>=153600").matches(&r));
        assert!(q("size:>=153600b").matches(&r));
        assert!(!q("size:>153600").matches(&r));
        assert!(q("size:153600").matches(&r), "= by default");
        assert!(q("size:=150k").matches(&r));
        assert!(q("size:<=150k").matches(&r));
        assert!(q("size:<1m").matches(&r));
        assert!(q("reqsize:2mb").matches(&r));
        assert!(q("reqsize:>1.5m").matches(&r));
        assert!(!q("reqsize:<2m").matches(&r));
        assert!(q("-size:>1m").matches(&r));
        for bad in [
            "size:big",
            "size:>",
            "size:10q",
            "size:>>1",
            "size:-1",
            "reqsize:1.k",
            "size:99999999999999999999m",
        ] {
            let e = errs(bad);
            assert_eq!(e.len(), 1, "{bad}");
            assert!(!e[0].reason.is_empty());
        }
    }

    #[test]
    fn duration_key_compares_in_ms_or_s() {
        let mut r = flow("/", None);
        r.duration_ms = Some(1500);
        assert!(q("duration:>1s").matches(&r));
        assert!(q("duration:>=1500").matches(&r));
        assert!(q("duration:>=1500ms").matches(&r));
        assert!(!q("duration:<1s").matches(&r));
        assert!(q("duration:1.5s").matches(&r));
        r.duration_ms = None;
        for t in ["duration:>1", "duration:<1", "duration:0", "duration:>=0"] {
            assert!(!q(t).matches(&r), "{t}: no duration never matches");
        }
        assert_eq!(errs("duration:5m").len(), 1);
        assert_eq!(errs("duration:fast").len(), 1);
    }

    #[test]
    fn path_scheme_and_proto_keys() {
        let mut r = flow("/v1/Items?q=1", None);
        assert!(q("path:/v1/items").matches(&r));
        assert!(!q("path:cdn").matches(&r), "path only, not the host");
        assert!(q("scheme:https").matches(&r));
        assert!(!q("scheme:http").matches(&r), "exact");
        assert!(q("proto:h1").matches(&r));
        assert!(!q("proto:h2").matches(&r));
        r.protocol = Some(Protocol::Http2);
        assert!(q("proto:h2").matches(&r));
        r.transport = Transport::Udp;
        r.protocol = None;
        assert!(q("proto:quic").matches(&r));
        assert!(!q("proto:h1").matches(&r));
        assert_eq!(errs("scheme:ftp").len(), 1);
        assert_eq!(errs("proto:h3").len(), 1);
    }

    #[test]
    fn websocket_keys() {
        let mut r = flow("/chat", None);
        assert!(!q("is:websocket").matches(&r) && !q("proto:ws").matches(&r));
        assert!(q("-is:websocket").matches(&r));
        // An upgrade the server refused: no messages, still a WebSocket.
        r.scheme = "wss".into();
        r.status = Some(403);
        assert!(q("is:websocket").matches(&r));
        assert!(q("proto:ws").matches(&r));
        assert!(q("scheme:wss").matches(&r) && !q("scheme:ws").matches(&r));
        assert!(q("proto:h1").matches(&r), "it is HTTP/1.1 all the same");
        r.scheme = "ws".into();
        assert!(q("scheme:ws").matches(&r) && q("is:websocket").matches(&r));
        // Messages make one too, whatever the scheme says.
        r.scheme = "https".into();
        r.ws_messages = 3;
        assert!(q("is:websocket").matches(&r) && q("proto:ws").matches(&r));
        assert!(!q("-proto:ws").matches(&r));
        assert!(errs("is:websocket").is_empty() && errs("scheme:wss").is_empty());
    }

    /// A CONNECT row as the proxy records it (`scheme`, `state`).
    fn connect_row(scheme: &str, state: FlowState) -> FlowSummary {
        let mut r = row(1, "a.test", "CONNECT", None);
        r.scheme = scheme.into();
        r.path = String::new();
        r.content_type = None;
        r.state = state;
        r.protocol = None;
        r
    }

    #[test]
    fn plain_tunnel_is_a_connect_that_neither_failed_nor_was_rejected() {
        for (what, r, plain) in [
            ("decrypted", connect_row("https", FlowState::Complete), true),
            ("raw", connect_row("tunnel", FlowState::Complete), true),
            ("open", connect_row("https", FlowState::Pending), true),
            (
                "TLS rejected",
                connect_row("https", FlowState::TlsRejected),
                false,
            ),
            (
                "refused",
                connect_row("https", FlowState::Error("no".into())),
                false,
            ),
            (
                "raw, failed",
                connect_row("tunnel", FlowState::Error("x".into())),
                false,
            ),
            ("a request", row(2, "a.test", "GET", Some(200)), false),
        ] {
            assert_eq!(q("tunnel:plain").matches(&r), plain, "{what}");
            assert_eq!(q("-tunnel:plain").matches(&r), !plain, "{what}");
        }
        assert!(!FlowQuery::parse("tunnel:raw").1.is_empty());
    }

    #[test]
    fn is_tunnel_is_only_a_decrypted_tunnel() {
        let decrypted = connect_row("https", FlowState::Complete);
        assert!(q("is:tunnel").matches(&decrypted));
        assert!(!q("-is:tunnel").matches(&decrypted));
        // Rows that must never be hidden by -is:tunnel.
        for (what, r) in [
            ("TLS rejected", connect_row("https", FlowState::TlsRejected)),
            ("raw tunnel", connect_row("tunnel", FlowState::Complete)),
            (
                "raw tunnel, failed",
                connect_row("tunnel", FlowState::Error("x".into())),
            ),
            (
                "refused",
                connect_row("https", FlowState::Error("no".into())),
            ),
            ("pending", connect_row("https", FlowState::Pending)),
            ("a request", row(1, "a", "GET", Some(200))),
        ] {
            assert!(!q("is:tunnel").matches(&r), "{what}");
            assert!(q("-is:tunnel").matches(&r), "{what}");
        }
        let mut quic = decrypted.clone();
        quic.transport = Transport::Udp;
        assert!(!q("is:tunnel").matches(&quic));
        assert!(
            flow_query_help()
                .iter()
                .any(|(k, _)| k.contains("is:tunnel"))
        );
    }

    #[test]
    fn scheme_tunnel_and_amount_bounds() {
        let raw = connect_row("tunnel", FlowState::Complete);
        assert!(q("scheme:tunnel").matches(&raw));
        // The bound applies to the amount in bytes, not the number typed.
        assert_eq!(errs("size:<999999999999999m").len(), 1);
        assert!(errs("size:<999999m").is_empty());
    }

    #[test]
    fn status_none_is_no_response() {
        let mut r = flow("/", None);
        assert!(!q("status:none").matches(&r));
        assert!(q("-status:none").matches(&r));
        r.status = None;
        assert!(q("status:none").matches(&r));
        assert!(!q("-status:none").matches(&r));
    }

    #[test]
    fn flow_token_reads_one_token() {
        let t = flow_token("-method:connect").expect("token");
        assert!(t.negated);
        assert_eq!(t.key, "method");
        assert_eq!(t.value, "connect");
        let t = flow_token("HOST:\"a b\"").expect("token");
        assert!(!t.negated);
        assert_eq!(t.key, "host");
        assert_eq!(t.value, "a b");
        assert!(flow_token("kind:nope").is_none(), "a bad value");
        assert!(flow_token("word").is_none(), "not keyed");
        assert!(flow_token("host:a host:b").is_none(), "one token only");
        assert!(flow_token("host:\"a").is_none());
    }

    fn hdr(name: &str, value: &str) -> aemu_proxy::Header {
        aemu_proxy::Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    fn content<'a>(
        req_headers: &'a [aemu_proxy::Header],
        res_headers: &'a [aemu_proxy::Header],
        req_body: BodyText<'a>,
        res_body: BodyText<'a>,
    ) -> FlowContent<'a> {
        FlowContent {
            req_headers,
            res_headers,
            req_body,
            res_body,
        }
    }

    fn cq(text: &str) -> ContentQuery {
        q(text).content().expect("a content query")
    }

    #[test]
    fn body_key_matches_either_body_ignoring_case() {
        let c = cq("body:HELLO");
        assert!(c.matches(&content(
            &[],
            &[],
            BodyText::Text("say Hello"),
            BodyText::Empty
        )));
        assert!(c.matches(&content(&[], &[], BodyText::Empty, BodyText::Text("hello"))));
        assert!(!c.matches(&content(
            &[],
            &[],
            BodyText::Text("bye"),
            BodyText::Text("bye")
        )));
        assert!(!c.matches(&content(&[], &[], BodyText::Empty, BodyText::Empty)));
    }

    #[test]
    fn header_key_matches_name_colon_value_lines() {
        let req = [hdr("Authorization", "Bearer abc")];
        let res = [hdr("Set-Cookie", "sid=1")];
        let none = BodyText::Empty;
        assert!(cq("header:authorization:bearer").matches(&content(&req, &res, none, none)));
        assert!(cq("header:\"set-cookie: sid\"").matches(&content(&req, &res, none, none)));
        assert!(!cq("header:bearer:authorization").matches(&content(&req, &res, none, none)));
        assert!(!cq("header:abc").matches(&content(&[], &res, none, none)));
    }

    #[test]
    fn req_and_res_keys_limit_the_side() {
        let none = BodyText::Empty;
        let rq = [hdr("X-Req", "alpha")];
        let rs = [hdr("X-Res", "beta")];
        let req_only = cq("req:alpha");
        assert!(req_only.matches(&content(&rq, &rs, none, none)));
        assert!(!req_only.matches(&content(&rs, &rq, none, none)));
        assert!(req_only.matches(&content(&[], &[], BodyText::Text("ALPHA"), none)));
        assert!(!req_only.matches(&content(&[], &[], none, BodyText::Text("alpha"))));
        let res_only = cq("res:alpha");
        assert!(res_only.matches(&content(&[], &[], none, BodyText::Text("alpha"))));
        assert!(!res_only.matches(&content(&[], &[], BodyText::Text("alpha"), none)));
        assert_eq!(req_only.sides(), (true, false));
        assert_eq!(res_only.sides(), (false, true));
        assert_eq!(cq("body:a").sides(), (true, true));
        assert_eq!(cq("req:a res:b").sides(), (true, true));
    }

    #[test]
    fn negated_body_on_an_unsearchable_body_never_matches() {
        let c = cq("-body:secret");
        let un = BodyText::Unsearchable;
        assert!(!c.matches(&content(&[], &[], un, BodyText::Empty)));
        assert!(!c.matches(&content(&[], &[], BodyText::Text("x"), un)));
        assert!(c.matches(&content(&[], &[], BodyText::Text("x"), BodyText::Empty)));
        assert!(!c.matches(&content(
            &[],
            &[],
            BodyText::Text("secret"),
            BodyText::Empty
        )));
    }

    #[test]
    fn positive_body_on_an_unsearchable_body_never_matches() {
        let c = cq("body:secret");
        let un = BodyText::Unsearchable;
        assert!(!c.matches(&content(&[], &[], un, un)));
        assert!(!c.matches(&content(&[], &[], un, BodyText::Text("nope"))));
        assert!(c.matches(&content(&[], &[], un, BodyText::Text("a secret"))));
    }

    struct Known(Option<bool>);
    impl FlowFacts for Known {
        fn content_match(&self, _id: aemu_proxy::FlowId) -> Option<bool> {
            self.0
        }
    }

    #[test]
    fn content_conditions_hide_rows_until_known() {
        let r = row(1, "a", "GET", Some(200));
        let query = q("host:a body:x");
        assert!(!query.matches(&r), "unknown through matches");
        assert!(!query.matches_with(&r, &NoFacts));
        assert!(!query.matches_with(&r, &Known(None)));
        assert!(!query.matches_with(&r, &Known(Some(false))));
        assert!(query.matches_with(&r, &Known(Some(true))));
        assert!(!query.matches_with(&row(1, "b", "GET", Some(200)), &Known(Some(true))));
        assert!(
            q("host:a").matches_with(&r, &NoFacts),
            "no content, no facts needed"
        );
        assert!(NoFacts.findings(aemu_proxy::FlowId(1)).is_none());
    }

    /// Logcat-style text for `ms` (as `parse_log_time_ms` counts them).
    fn stamp_of(ms: u64) -> String {
        let (s, msec) = (ms / 1000, ms % 1000);
        let (days, secs) = (s / 86_400, s % 86_400);
        let lens = [31u64, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let (mut mo, mut day) = (0usize, days);
        while day >= lens[mo] {
            day -= lens[mo];
            mo += 1;
        }
        format!(
            "{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
            mo + 1,
            day + 1,
            secs / 3600,
            secs / 60 % 60,
            secs % 60,
            msec
        )
    }

    #[test]
    fn flow_after_and_before_use_local_time() {
        let mut r = row(1, "a.com", "GET", Some(200));
        r.started = OffsetDateTime::from_unix_timestamp(1_765_843_200).unwrap()
            + time::Duration::milliseconds(250);
        let local = crate::query_time(r.started);
        let ms = crate::parse_log_time_ms(&local).unwrap();
        let bound = |text: &str| {
            let (query, e) = FlowQuery::parse(text);
            assert!(e.is_empty(), "{text}: {e:?}");
            query.matches(&r)
        };
        let key = |k: &str, delta: i64| format!("{k}:\"{}\"", stamp_of((ms as i64 + delta) as u64));
        assert!(bound(&key("after", 0)), "inclusive");
        assert!(bound(&key("before", 0)), "inclusive");
        assert!(!bound(&key("after", 1)));
        assert!(bound(&key("after", -1)));
        assert!(!bound(&key("before", -1)));
        assert!(bound(&key("before", 1)));
        assert!(!bound(&format!(
            "{} {}",
            key("after", -1000),
            key("before", -1)
        )));
        // Seconds only is fine; a time that isn't one is skipped with a message.
        assert!(FlowQuery::parse("after:\"05-01 10:00:00\"").1.is_empty());
        for bad in ["after:\"05-01 25:00:00\"", "before:05-01", "after:nope"] {
            let (q, e) = FlowQuery::parse(bad);
            assert_eq!(e.len(), 1, "{bad}");
            assert!(e[0].reason.contains("time"), "{}", e[0].reason);
            assert!(q.matches(&r), "{bad} is skipped");
        }
    }

    #[test]
    fn matches_meta_ignores_content() {
        let r = row(1, "a", "GET", Some(200));
        assert!(q("host:a body:x").matches_meta(&r));
        assert!(!q("host:b body:x").matches_meta(&r));
        assert!(q("body:x").matches_meta(&r));
        assert!(q("host:a").content().is_none());
    }

    #[test]
    fn quoted_body_value_keeps_spaces() {
        let c = cq("body:\"two words\"");
        assert!(c.matches(&content(
            &[],
            &[],
            BodyText::Text("one Two Words here"),
            BodyText::Empty
        )));
        assert!(!c.matches(&content(
            &[],
            &[],
            BodyText::Text("two  words"),
            BodyText::Empty
        )));
        let t = flow_token("body:\"two words\"").expect("token");
        assert_eq!(t.key, "body");
        assert_eq!(t.value, "two words");
    }

    #[test]
    fn empty_body_value_is_an_error() {
        for key in ["body", "header", "req", "res"] {
            assert_eq!(errs(&format!("{key}:")).len(), 1, "{key}");
        }
    }

    #[test]
    fn edited_filter_matches_hand_and_rules() {
        let mut r = row(1, "a", "GET", Some(200));
        for t in ["edited:hand", "edited:rules", "edited:any"] {
            assert!(!q(t).matches(&r), "{t}");
            assert!(q(&format!("-{t}")).matches(&r), "{t}");
        }
        r.req_edit = aemu_proxy::EditMark {
            rules: false,
            hand: true,
        };
        assert!(q("edited:hand").matches(&r) && q("EDITED:Hand").matches(&r));
        assert!(!q("edited:rules").matches(&r));
        assert!(q("edited:any").matches(&r));
        r.req_edit = Default::default();
        r.res_edit = aemu_proxy::EditMark {
            rules: true,
            hand: false,
        };
        assert!(!q("edited:hand").matches(&r));
        assert!(q("edited:rules").matches(&r) && q("edited:any").matches(&r));
        r.res_edit.hand = true;
        assert!(q("edited:hand edited:rules").matches(&r));
        assert_eq!(errs("edited:someone").len(), 1);
        assert!(FLOW_QUERY_KEYS.contains(&"edited"));
        assert!(
            flow_query_help()
                .iter()
                .any(|(example, _)| example.contains("edited:hand"))
        );
    }

    #[test]
    fn is_edited_and_is_sent() {
        let mut r = row(1, "a", "GET", Some(200));
        assert!(!q("is:edited").matches(&r) && !q("is:sent").matches(&r));
        assert!(q("-is:edited").matches(&r) && q("-is:sent").matches(&r));
        r.res_edit = aemu_proxy::EditMark {
            rules: true,
            hand: false,
        };
        assert!(q("is:edited").matches(&r));
        r.res_edit = Default::default();
        r.req_edit = aemu_proxy::EditMark {
            rules: false,
            hand: true,
        };
        assert!(q("is:edited").matches(&r));
        for origin in [aemu_proxy::Origin::Repeater, aemu_proxy::Origin::Intruder] {
            r.origin = origin;
            assert!(q("is:sent").matches(&r));
        }
        r.origin = aemu_proxy::Origin::Device;
        assert!(!q("is:sent").matches(&r));
    }

    fn enc(name: &str) -> Vec<Header> {
        vec![hdr("Content-Encoding", name)]
    }

    fn deflated(data: &[u8], zlib: bool) -> Vec<u8> {
        use std::io::Write;
        if zlib {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        } else {
            let mut e =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        }
    }

    #[test]
    fn body_text_caps_plain_text_at_1_mib() {
        let big = vec![b'a'; MAX_SEARCH_BYTES + 5000];
        assert_eq!(body_text(&[], &big).unwrap().len(), MAX_SEARCH_BYTES);
        assert_eq!(body_text(&enc("identity"), b"hi").as_deref(), Some("hi"));
        assert_eq!(
            body_text(&[], b"\xff\xfeok").as_deref(),
            Some("\u{fffd}\u{fffd}ok")
        );
    }

    #[test]
    fn body_text_stops_a_gzip_bomb_at_1_mib() {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(&vec![0u8; 8 * 1024 * 1024]).unwrap();
        let bomb = e.finish().unwrap();
        assert!(bomb.len() < 100 * 1024);
        let text = body_text(&enc("GZIP"), &bomb).expect("readable");
        assert_eq!(text.len(), MAX_SEARCH_BYTES);
        let z = deflated(&vec![b'x'; 4 * 1024 * 1024], true);
        assert_eq!(
            body_text(&enc("deflate"), &z).unwrap().len(),
            MAX_SEARCH_BYTES
        );
    }

    #[test]
    fn body_text_reads_zlib_and_raw_deflate() {
        for zlib in [true, false] {
            let data = deflated(b"hello deflate", zlib);
            assert_eq!(
                body_text(&enc("deflate"), &data).as_deref(),
                Some("hello deflate"),
                "zlib: {zlib}"
            );
        }
    }

    #[test]
    fn body_text_leaves_unreadable_bodies_unsearchable() {
        assert!(body_text(&enc("br"), b"anything").is_none());
        assert!(body_text(&enc("zstd"), b"anything").is_none());
        assert!(body_text(&enc("gzip, br"), b"anything").is_none());
        assert!(body_text(&enc("gzip"), b"not gzip at all").is_none());
        let mut bad = Vec::new();
        {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(&mut bad, flate2::Compression::default());
            e.write_all(&vec![7u8; 10_000]).unwrap();
            e.finish().unwrap();
        }
        bad.truncate(bad.len() / 2);
        assert!(body_text(&enc("gzip"), &bad).is_none(), "truncated gzip");
        assert!(body_text(&enc("deflate"), b"\x00garbage\xff").is_none());
    }

    #[test]
    fn body_sides_ignore_headers_and_split_by_side() {
        let sides = |t: &str| cq(t).body_sides();
        assert_eq!(sides("header:x"), (false, false));
        assert_eq!(sides("req:x"), (true, false));
        assert_eq!(sides("res:x"), (false, true));
        assert_eq!(sides("body:x"), (true, true));
        assert_eq!(sides("header:a req:b"), (true, false));
        assert!(cq("body:x").headers_only().is_none());
        assert!(cq("body:x header:y").headers_only().is_some());
    }
}
