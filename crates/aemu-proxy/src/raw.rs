//! An editable text form of an HTTP request or response head.
//!
//! Everything here is untrusted: a head typed by the owner, rule output or a
//! recorded message. Header names must be RFC 7230 tokens, values must pass
//! `http::HeaderValue::from_bytes` (no CR, LF, NUL or other control byte),
//! and any control character but tab in a head line is refused (a lone CR
//! included). Heads are capped at 64 KiB, 200 headers and a 16 KiB target.
//! Bodies are edited separately; `Content-Length` and `Transfer-Encoding`
//! are always set by us after an edit (`fix_framing`).

use std::fmt;

use http::{HeaderName, HeaderValue, Method};

use crate::flow::{Header, path_without_query};

/// The largest body that can be edited as text.
pub const MAX_EDIT_BODY: usize = 1024 * 1024;
/// The largest head text.
pub const MAX_EDIT_HEAD: usize = 64 * 1024;
/// The longest request target.
pub const MAX_TARGET: usize = 16 * 1024;
/// The most header lines in an edited head.
pub const MAX_EDIT_HEADERS: usize = 200;
/// The longest method.
const MAX_METHOD: usize = 64;

/// Headers that describe one connection, not the message.
pub const HOP_BY_HOP: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// A request head in editable form.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    pub headers: Vec<Header>,
}

/// A response head in editable form.
#[derive(Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<Header>,
}

impl fmt::Debug for RequestHead {
    /// Header names and value lengths only; the target without its query.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestHead")
            .field("method", &self.method)
            .field("target", &path_without_query(&self.target))
            .field("headers", &self.headers)
            .finish()
    }
}

impl fmt::Debug for ResponseHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseHead")
            .field("status", &self.status)
            .field("reason", &format_args!("<{} bytes>", self.reason.len()))
            .field("headers", &self.headers)
            .finish()
    }
}

/// Why an edited head was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    HeadTooLarge,
    BodyTooLarge,
    TooManyHeaders,
    StartLine(String),
    AbsoluteTarget,
    Target,
    AfterHead,
    HeaderName { line: usize },
    HeaderValue { line: usize },
    ControlCharacter { line: usize },
    Status,
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EditError::HeadTooLarge => {
                write!(f, "The head is larger than {} KiB", MAX_EDIT_HEAD / 1024)
            }
            EditError::BodyTooLarge => {
                write!(f, "The body is larger than {} MiB", MAX_EDIT_BODY / (1024 * 1024))
            }
            EditError::TooManyHeaders => write!(f, "More than {MAX_EDIT_HEADERS} headers"),
            EditError::StartLine(why) => write!(f, "Line 1: {why}"),
            EditError::Target => f.write_str(
                "Line 1: the path can't hold spaces, '#' or non-ASCII characters; percent-encode them",
            ),
            EditError::AfterHead => f.write_str(
                "The head ends at the first blank line; text after it isn't part of the head (edit the body separately)",
            ),
            EditError::AbsoluteTarget => f.write_str(
                "Line 1: the target must be a path like /index.html (or *). The server can't be changed here; use the Repeater",
            ),
            EditError::HeaderName { line } => write!(
                f,
                "Line {line}: a header name can only hold letters, digits and ! # $ % & ' * + - . ^ _ ` | ~"
            ),
            EditError::HeaderValue { line } => write!(
                f,
                "Line {line}: a header value can't hold a line break, NUL or other control character"
            ),
            EditError::ControlCharacter { line } => {
                write!(f, "Line {line}: control characters (such as a lone CR) aren't allowed")
            }
            EditError::Status => f.write_str(
                "Line 1: the status must be a number from 200 to 599 (a 1xx status can't end a response)",
            ),
        }
    }
}

impl std::error::Error for EditError {}

fn check_name(name: &str) -> bool {
    !name.is_empty() && HeaderName::from_bytes(name.as_bytes()).is_ok()
}

/// Checks headers built in code (rule output, Intruder expansion).
pub fn validate_headers(headers: &[Header]) -> Result<(), EditError> {
    if headers.len() > MAX_EDIT_HEADERS {
        return Err(EditError::TooManyHeaders);
    }
    let mut size = 0usize;
    let mut hosts = 0;
    for (i, h) in headers.iter().enumerate() {
        let line = i + 2;
        size = size.saturating_add(h.name.len() + h.value.len() + 4);
        if size > MAX_EDIT_HEAD {
            return Err(EditError::HeadTooLarge);
        }
        if h.name.eq_ignore_ascii_case("host") {
            hosts += 1;
            if hosts > 1 {
                return Err(EditError::HeaderName { line });
            }
        }
        if !check_name(&h.name) {
            return Err(EditError::HeaderName { line });
        }
        if HeaderValue::from_bytes(&h.value).is_err() {
            return Err(EditError::HeaderValue { line });
        }
    }
    Ok(())
}

/// The head's lines: split on `\n`, one optional `\r` removed. Stops at the
/// first empty line; text after it is refused.
fn head_lines(text: &str) -> Result<Vec<&str>, EditError> {
    if text.len() > MAX_EDIT_HEAD {
        return Err(EditError::HeadTooLarge);
    }
    let mut lines = Vec::new();
    let mut rest = text.split('\n');
    for raw in rest.by_ref() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    if rest.any(|l| !l.strip_suffix('\r').unwrap_or(l).is_empty()) {
        return Err(EditError::AfterHead);
    }
    for (i, line) in lines.iter().enumerate() {
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(EditError::ControlCharacter { line: i + 1 });
        }
    }
    Ok(lines)
}

fn parse_headers(lines: &[&str]) -> Result<Vec<Header>, EditError> {
    if lines.len() > MAX_EDIT_HEADERS {
        return Err(EditError::TooManyHeaders);
    }
    let mut headers = Vec::with_capacity(lines.len());
    let mut has_host = false;
    for (i, line) in lines.iter().enumerate() {
        let n = i + 2;
        let Some((name, value)) = line.split_once(':') else {
            return Err(EditError::HeaderName { line: n });
        };
        if !check_name(name) {
            return Err(EditError::HeaderName { line: n });
        }
        if name.eq_ignore_ascii_case("host") {
            if has_host {
                return Err(EditError::HeaderName { line: n });
            }
            has_host = true;
        }
        let value = value.trim_matches([' ', '\t']);
        if HeaderValue::from_bytes(value.as_bytes()).is_err() {
            return Err(EditError::HeaderValue { line: n });
        }
        headers.push(Header {
            name: name.to_string(),
            value: value.as_bytes().to_vec(),
        });
    }
    Ok(headers)
}

fn is_supported_version(v: &str) -> bool {
    matches!(v, "HTTP/1.1" | "HTTP/1.0")
}

/// Parses an edited request head (origin-form or `*` targets only).
pub fn parse_request_head(text: &str) -> Result<RequestHead, EditError> {
    let lines = head_lines(text)?;
    let Some((start, rest)) = lines.split_first() else {
        return Err(EditError::StartLine("the request line is missing".into()));
    };
    let parts: Vec<&str> = start.split(' ').collect();
    let [method, target, version] = parts[..] else {
        return Err(EditError::StartLine(
            "expected METHOD /path HTTP/1.1".into(),
        ));
    };
    if method.len() > MAX_METHOD || Method::from_bytes(method.as_bytes()).is_err() {
        return Err(EditError::StartLine("the method isn't valid".into()));
    }
    if !is_supported_version(version) {
        return Err(EditError::StartLine(
            "the version must be HTTP/1.1 or HTTP/1.0".into(),
        ));
    }
    if target.len() > MAX_TARGET {
        return Err(EditError::StartLine(
            "the target is longer than 16 KiB".into(),
        ));
    }
    if !(target.starts_with('/') || target == "*") {
        return Err(EditError::AbsoluteTarget);
    }
    if !target.bytes().all(|b| b.is_ascii_graphic() && b != b'#') {
        return Err(EditError::Target);
    }
    let headers = parse_headers(rest)?;
    Ok(RequestHead {
        method: method.to_string(),
        target: target.to_string(),
        headers,
    })
}

/// Parses an edited response head.
pub fn parse_response_head(text: &str) -> Result<ResponseHead, EditError> {
    let lines = head_lines(text)?;
    let Some((start, rest)) = lines.split_first() else {
        return Err(EditError::StartLine("the status line is missing".into()));
    };
    let mut parts = start.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !is_supported_version(version) {
        return Err(EditError::StartLine("expected HTTP/1.1 200 OK".into()));
    }
    let code = parts.next().unwrap_or("");
    let status: u16 = if code.len() == 3 {
        code.parse().map_err(|_| EditError::Status)?
    } else {
        0
    };
    // 1xx is informational, never the final response sent here.
    if !(200..=599).contains(&status) {
        return Err(EditError::Status);
    }
    let reason = parts.next().unwrap_or("").to_string();
    let headers = parse_headers(rest)?;
    Ok(ResponseHead {
        status,
        reason,
        headers,
    })
}

fn render_headers(out: &mut String, headers: &[Header]) {
    for h in headers {
        out.push_str(&h.name);
        out.push_str(": ");
        out.push_str(&String::from_utf8_lossy(&h.value));
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
}

/// The head as text with an `HTTP/1.1` start line and `\r\n` endings. (An h2
/// request's authority is added by the caller as a `Host` header.)
pub fn render_request_head(h: &RequestHead) -> String {
    let mut out = format!("{} {} HTTP/1.1\r\n", h.method, h.target);
    render_headers(&mut out, &h.headers);
    out
}

/// See [`render_request_head`].
pub fn render_response_head(h: &ResponseHead) -> String {
    let mut out = if h.reason.is_empty() {
        format!("HTTP/1.1 {}\r\n", h.status)
    } else {
        format!("HTTP/1.1 {} {}\r\n", h.status, h.reason)
    };
    render_headers(&mut out, &h.headers);
    out
}

/// The standard reason phrase of `status` (`""` when it has none), as a
/// status line without the server's own shows it.
pub fn canonical_reason(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("")
}

/// The body as text if it can be edited: UTF-8 with no control character
/// but tab, CR and LF.
pub fn editable_text(body: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(body).ok()?;
    text.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n'))
        .then_some(text)
}

fn drop_framing(headers: &mut Vec<Header>) {
    headers.retain(|h| {
        !(h.name.eq_ignore_ascii_case("content-length")
            || h.name.eq_ignore_ascii_case("transfer-encoding"))
    });
}

/// Removes `Transfer-Encoding` and every `Content-Length`, then adds one
/// `Content-Length` for the body.
pub fn fix_framing(headers: &mut Vec<Header>, body_len: usize) {
    drop_framing(headers);
    headers.push(Header {
        name: "Content-Length".into(),
        value: body_len.to_string().into_bytes(),
    });
}

/// Like [`fix_framing`] for a response: an empty body of a status that
/// carries none (1xx, 204, 304) gets no `Content-Length`.
pub fn fix_response_framing(status: u16, headers: &mut Vec<Header>, body_len: usize) {
    if body_len == 0 && (status < 200 || status == 204 || status == 304) {
        drop_framing(headers);
    } else {
        fix_framing(headers, body_len);
    }
}

/// Like [`fix_framing`] for a request: a zero-length body of a method that
/// carries none (GET, HEAD, DELETE, OPTIONS, TRACE, CONNECT) gets no
/// `Content-Length`.
pub fn fix_request_framing(method: &str, headers: &mut Vec<Header>, body_len: usize) {
    let bodyless = ["GET", "HEAD", "DELETE", "OPTIONS", "TRACE", "CONNECT"]
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method));
    if body_len == 0 && bodyless {
        drop_framing(headers);
    } else {
        fix_framing(headers, body_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    #[test]
    fn request_head_roundtrips() {
        let head = RequestHead {
            method: "POST".into(),
            target: "/a?b=1".into(),
            headers: vec![
                h("Host", "x"),
                h("X-A", "1"),
                h("X-A", "2"),
                h("Accept", "*/*"),
            ],
        };
        let back = parse_request_head(&render_request_head(&head)).unwrap();
        assert_eq!(back, head);
        let resp = ResponseHead {
            status: 404,
            reason: "Not Found".into(),
            headers: vec![h("A", "b")],
        };
        assert_eq!(
            parse_response_head(&render_response_head(&resp)).unwrap(),
            resp
        );
    }

    #[test]
    fn crlf_in_a_header_value_is_refused() {
        let r = validate_headers(&[h("X-A", "1\r\nX-B: 2")]);
        assert!(matches!(r, Err(EditError::HeaderValue { .. })));
    }

    #[test]
    fn lone_cr_is_refused() {
        let r = parse_request_head("GET / HTTP/1.1\nX-A: 1\rX-B: 2\n\n");
        assert_eq!(r.unwrap_err(), EditError::ControlCharacter { line: 2 });
    }

    #[test]
    fn nul_is_refused() {
        assert!(matches!(
            parse_request_head("GET / HTTP/1.1\r\nX-A: a\0b\r\n\r\n"),
            Err(EditError::ControlCharacter { line: 2 })
        ));
        assert!(matches!(
            validate_headers(&[h("X-A", "a\0b")]),
            Err(EditError::HeaderValue { .. })
        ));
    }

    #[test]
    fn bad_header_name_is_refused() {
        for bad in ["X A: 1", ":path: /", "é: 1"] {
            let text = format!("GET / HTTP/1.1\r\n{bad}\r\n\r\n");
            assert_eq!(
                parse_request_head(&text).unwrap_err(),
                EditError::HeaderName { line: 2 },
                "{bad}"
            );
        }
    }

    #[test]
    fn lf_only_line_endings_are_accepted() {
        let r = parse_request_head("GET /x HTTP/1.1\nHost: a\nX: b\n\n").unwrap();
        assert_eq!(r.headers.len(), 2);
        assert_eq!(r.target, "/x");
    }

    #[test]
    fn absolute_target_in_an_edit_is_refused() {
        assert_eq!(
            parse_request_head("GET http://other/ HTTP/1.1\r\n\r\n").unwrap_err(),
            EditError::AbsoluteTarget
        );
        assert!(parse_request_head("OPTIONS * HTTP/1.1\r\n\r\n").is_ok());
    }

    #[test]
    fn head_over_64_kib_is_refused() {
        let text = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_EDIT_HEAD));
        assert_eq!(
            parse_request_head(&text).unwrap_err(),
            EditError::HeadTooLarge
        );
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_TARGET));
        assert!(matches!(
            parse_request_head(&long),
            Err(EditError::StartLine(_))
        ));
    }

    #[test]
    fn too_many_headers_are_refused() {
        let mut text = String::from("GET / HTTP/1.1\r\n");
        for i in 0..201 {
            text.push_str(&format!("X-{i}: 1\r\n"));
        }
        assert_eq!(
            parse_request_head(&text).unwrap_err(),
            EditError::TooManyHeaders
        );
        let ok: Vec<Header> = (0..200).map(|i| h(&format!("X-{i}"), "1")).collect();
        assert!(validate_headers(&ok).is_ok());
        let many: Vec<Header> = (0..201).map(|i| h(&format!("X-{i}"), "1")).collect();
        assert_eq!(validate_headers(&many), Err(EditError::TooManyHeaders));
    }

    #[test]
    fn status_out_of_range_is_refused() {
        // 1xx is informational, never a final response (hyper would send
        // 500 instead, or a 101 would start an upgrade).
        for s in ["99", "1000", "abc", "600", "100", "101", "199"] {
            let r = parse_response_head(&format!("HTTP/1.1 {s} X\r\n\r\n"));
            assert_eq!(r.unwrap_err(), EditError::Status, "{s}");
        }
        assert_eq!(
            parse_response_head("HTTP/1.1 204\r\n\r\n").unwrap().status,
            204
        );
    }

    #[test]
    fn content_length_is_recomputed() {
        let mut hs = vec![
            h("Content-Length", "5"),
            h("X", "1"),
            h("content-length", "9"),
        ];
        fix_framing(&mut hs, 3);
        let cl: Vec<_> = hs
            .iter()
            .filter(|x| x.name.eq_ignore_ascii_case("content-length"))
            .collect();
        assert_eq!(cl.len(), 1);
        assert_eq!(cl[0].value, b"3");
        let mut get = vec![h("Content-Length", "5")];
        fix_request_framing("GET", &mut get, 0);
        assert!(get.is_empty());
        fix_request_framing("POST", &mut get, 0);
        assert_eq!(get[0].value, b"0");
    }

    #[test]
    fn transfer_encoding_is_dropped_on_fix() {
        let mut hs = vec![h("Transfer-Encoding", "chunked")];
        fix_framing(&mut hs, 0);
        assert!(
            hs.iter()
                .all(|x| !x.name.eq_ignore_ascii_case("transfer-encoding"))
        );
    }

    #[test]
    fn binary_body_is_not_editable_text() {
        assert_eq!(editable_text(b"a\tb\r\nc"), Some("a\tb\r\nc"));
        assert_eq!(editable_text(b"a\0b"), None);
        assert_eq!(editable_text(&[0xff, 0xfe]), None);
    }

    #[test]
    fn editable_error_texts_name_the_line() {
        let e = parse_request_head("GET / HTTP/1.1\nA: 1\nB: 2\nC: 3\u{1}\n").unwrap_err();
        assert_eq!(
            e.to_string(),
            "Line 4: control characters (such as a lone CR) aren't allowed"
        );
        assert_eq!(
            EditError::HeaderValue { line: 4 }.to_string(),
            "Line 4: a header value can't hold a line break, NUL or other control character"
        );
    }

    #[test]
    fn odd_targets_are_refused() {
        for t in ["/a\tb", "/a#b", "/ä", "/a\u{85}b"] {
            let r = parse_request_head(&format!("GET {t} HTTP/1.1\r\n\r\n"));
            assert!(
                matches!(
                    r,
                    Err(EditError::Target) | Err(EditError::ControlCharacter { .. })
                ),
                "{t:?}"
            );
        }
        let r = parse_request_head("GET /a\tHTTP/1.0 HTTP/1.1\r\n\r\n");
        assert_eq!(r.unwrap_err(), EditError::Target);
        assert_eq!(
            EditError::Target.to_string(),
            "Line 1: the path can't hold spaces, '#' or non-ASCII characters; percent-encode them"
        );
        assert!(parse_request_head("GET /a%20b?q=1&r=%C3%A4 HTTP/1.1\r\n\r\n").is_ok());
        assert_eq!(
            parse_request_head("CONNECT example.com:443 HTTP/1.1\r\n\r\n").unwrap_err(),
            EditError::AbsoluteTarget
        );
    }

    #[test]
    fn only_http_1_versions_are_accepted() {
        assert!(parse_request_head("GET / HTTP/1.0\r\n\r\n").is_ok());
        for v in ["HTTP/9", "HTTP/2", "HTTP/", "HTTP/1.2", "http/1.1"] {
            assert!(
                matches!(
                    parse_request_head(&format!("GET / {v}\r\n\r\n")),
                    Err(EditError::StartLine(_))
                ),
                "{v}"
            );
            assert!(
                matches!(
                    parse_response_head(&format!("{v} 200 OK\r\n\r\n")),
                    Err(EditError::StartLine(_))
                ),
                "{v}"
            );
        }
        assert!(parse_response_head("HTTP/1.0 200 OK\r\n\r\n").is_ok());
    }

    #[test]
    fn built_heads_are_capped_by_size() {
        let big = [h("X", &"a".repeat(65 * 1024))];
        assert_eq!(validate_headers(&big), Err(EditError::HeadTooLarge));
        assert!(validate_headers(&[h("X", &"a".repeat(1000))]).is_ok());
    }

    #[test]
    fn duplicate_host_is_refused() {
        let r = parse_request_head("GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n");
        assert_eq!(r.unwrap_err(), EditError::HeaderName { line: 3 });
        assert!(validate_headers(&[h("Host", "a"), h("HOST", "b")]).is_err());
    }

    #[test]
    fn text_after_the_blank_line_names_its_own_error() {
        let e = parse_request_head("GET / HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n").unwrap_err();
        assert_eq!(e, EditError::AfterHead);
        assert!(
            e.to_string()
                .starts_with("The head ends at the first blank line")
        );
    }

    #[test]
    fn debug_hides_values() {
        let head = RequestHead {
            method: "GET".into(),
            target: "/p?token=SECRET".into(),
            headers: vec![h("Authorization", "SECRET")],
        };
        assert!(!format!("{head:?}").contains("SECRET"));
    }

    #[test]
    fn random_heads_never_panic() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        };
        let alphabet = b"GET /:\r\n\t HTTP/1.1aX-\0\xff\x80";
        for _ in 0..10_000 {
            let len = usize::from(next()) % 200;
            let bytes: Vec<u8> = (0..len)
                .map(|_| {
                    if next() % 2 == 0 {
                        next()
                    } else {
                        alphabet[usize::from(next()) % alphabet.len()]
                    }
                })
                .collect();
            let text = String::from_utf8_lossy(&bytes);
            let _ = parse_request_head(&text);
            let _ = parse_response_head(&text);
        }
    }
}
