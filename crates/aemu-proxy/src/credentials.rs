//! Credentials in recorded flows: finding them before an export, and
//! masking them for "Export without credentials" (HAR) and "Copy without
//! credentials" (cURL).
//!
//! The secret rules live once, in `aemu-core` (`has_secret`); this crate
//! can't depend on it, so the check is passed in as `is_secret`. Such a
//! check looks only at the start of the text it gets (4 KiB for
//! `has_secret`), so longer text is checked in overlapping windows.

use crate::flow::{FlowDetail, FlowSummary, Header};

/// Whether an export keeps credentials or masks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialMode {
    Keep,
    Redact,
}

/// What a masked value becomes.
pub const REDACTED: &str = "[redacted]";

/// Headers that always carry credentials (names compared ignoring case).
const CREDENTIAL_HEADERS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

/// One window handed to `is_secret` (the core's rules look at 4 KiB).
const WINDOW: usize = 4096;
/// How far windows overlap, so a secret across a window edge is still seen
/// from its start (every rule's start fits well within this).
pub(crate) const OVERLAP: usize = 1024;

/// The most query parameters listed per URL.
pub(crate) const MAX_PARAMS: usize = 1000;

/// Whether the header named `name` always carries credentials.
pub fn is_credential_header(name: &str) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .any(|c| c.eq_ignore_ascii_case(name))
}

/// The largest char boundary of `text` at or below `i`.
fn floor_boundary(text: &str, mut i: usize) -> usize {
    i = i.min(text.len());
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// The smallest char boundary of `text` at or above `i`.
fn ceil_boundary(text: &str, mut i: usize) -> usize {
    i = i.min(text.len());
    while !text.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// The last [`OVERLAP`] bytes of `text` (at a char boundary): what the
/// next piece of a streamed text is checked together with.
pub(crate) fn overlap_tail(text: &str) -> &str {
    let start = ceil_boundary(text, text.len().saturating_sub(OVERLAP));
    text.get(start..).unwrap_or("")
}

/// Whether `is_secret` flags any part of `text` (checked in overlapping
/// windows of 4 KiB).
pub(crate) fn any_secret(text: &str, is_secret: &dyn Fn(&str) -> bool) -> bool {
    let mut start: usize = 0;
    loop {
        let end = floor_boundary(text, start.saturating_add(WINDOW));
        if is_secret(text.get(start..end).unwrap_or("")) {
            return true;
        }
        if end >= text.len() {
            return false;
        }
        // Windows are at least WINDOW - 3 long, so this moves forward.
        start = ceil_boundary(text, end - OVERLAP).max(start + 1);
    }
}

/// Whether a flow carries credentials: an `Authorization`,
/// `Proxy-Authorization`, `Cookie` or `Set-Cookie` header on either side,
/// or a secret (`is_secret`, for example `aemu_core::has_secret`) in a
/// header, the URL or `req_body` (the request body, or the part of it the
/// caller has; invalid UTF-8 is checked lossily).
pub fn has_credentials(d: &FlowDetail, req_body: &[u8], is_secret: impl Fn(&str) -> bool) -> bool {
    let check = |text: &str| any_secret(text, &is_secret);
    let headers = d.req_headers.iter().chain(&d.res_headers);
    for h in headers {
        if is_credential_header(&h.name)
            || check(&format!(
                "{}: {}",
                h.name,
                String::from_utf8_lossy(&h.value)
            ))
        {
            return true;
        }
    }
    check(&d.summary.url()) || check(&String::from_utf8_lossy(req_body))
}

/// `%XX` decoded (other bytes as they are; `+` is a space when `plus`),
/// then lossy UTF-8.
fn percent_decode(text: &str, plus: bool) -> String {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let hex = |c: u8| (c as char).to_digit(16);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A URL path split into its parts: path, query (without `?`) and
/// fragment (without `#`).
fn split_path(path: &str) -> (&str, Option<&str>, Option<&str>) {
    let (rest, fragment) = match path.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (path, None),
    };
    match rest.split_once('?') {
        Some((p, q)) => (p, Some(q), fragment),
        None => (rest, None, fragment),
    }
}

/// Masks credentials in what an export writes. With `Keep` everything
/// passes unchanged (lossy UTF-8 only).
pub(crate) struct Redactor<'a> {
    pub(crate) mode: CredentialMode,
    pub(crate) is_secret: &'a dyn Fn(&str) -> bool,
}

impl Redactor<'_> {
    pub(crate) fn redacting(&self) -> bool {
        self.mode == CredentialMode::Redact
    }

    fn flags(&self, text: &str) -> bool {
        any_secret(text, self.is_secret)
    }

    /// A header's value as text; in Redact mode `[redacted]` for a
    /// credential header or a value `is_secret` flags.
    pub(crate) fn header_value(&self, h: &Header) -> String {
        let value = String::from_utf8_lossy(&h.value).into_owned();
        if self.redacting()
            && (is_credential_header(&h.name) || self.flags(&format!("{}: {value}", h.name)))
        {
            return REDACTED.to_owned();
        }
        value
    }

    /// Whether a query pair (raw, as in the URL) must be masked.
    fn masks_pair(&self, name: &str, value: &str) -> bool {
        self.redacting()
            && (self.flags(&format!("{name}={value}"))
                || self.flags(&format!(
                    "{}={}",
                    percent_decode(name, true),
                    percent_decode(value, true)
                )))
    }

    /// The flow's URL; in Redact mode every path segment, query value and
    /// fragment that `is_secret` flags (a query value alone or as
    /// `name=value`) is `[redacted]`.
    pub(crate) fn url(&self, s: &FlowSummary) -> String {
        if !self.redacting() {
            return s.url();
        }
        let (path, query, fragment) = split_path(&s.path);
        let mask = |part: &str| -> String {
            if self.flags(part) || self.flags(&percent_decode(part, false)) {
                REDACTED.to_owned()
            } else {
                part.to_owned()
            }
        };
        let mut out = path.split('/').map(mask).collect::<Vec<_>>().join("/");
        if let Some(q) = query {
            out.push('?');
            let pairs: Vec<String> = q
                .split('&')
                .map(|pair| match pair.split_once('=') {
                    Some((n, v)) if self.masks_pair(n, v) => format!("{n}={REDACTED}"),
                    Some(_) => pair.to_owned(),
                    None => mask(pair),
                })
                .collect();
            out.push_str(&pairs.join("&"));
        }
        if let Some(f) = fragment {
            out.push('#');
            out.push_str(&mask(f));
        }
        let summary = FlowSummary {
            path: out,
            ..s.clone()
        };
        summary.url()
    }

    /// The query's `(name, value)` pairs, percent-decoded (lossy); flagged
    /// values masked as in [`url`](Self::url). At most [`MAX_PARAMS`].
    pub(crate) fn query(&self, s: &FlowSummary) -> Vec<(String, String)> {
        let (_, query, _) = split_path(&s.path);
        let Some(q) = query else {
            return Vec::new();
        };
        q.split('&')
            .filter(|pair| !pair.is_empty())
            .take(MAX_PARAMS)
            .map(|pair| match pair.split_once('=') {
                Some((n, v)) if self.masks_pair(n, v) => {
                    (percent_decode(n, true), REDACTED.to_owned())
                }
                Some((n, v)) => (percent_decode(n, true), percent_decode(v, true)),
                // A bare word: masked whole, like in the URL.
                None if self.redacting()
                    && (self.flags(pair) || self.flags(&percent_decode(pair, true))) =>
                {
                    (REDACTED.to_owned(), String::new())
                }
                None => (percent_decode(pair, true), String::new()),
            })
            .collect()
    }

    /// Whether a body must be left out: in Redact mode, when `is_secret`
    /// flags any part of its text.
    pub(crate) fn hides_body(&self, text: &str) -> bool {
        self.redacting() && self.flags(text)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::flow::{BodyInfo, FlowId, FlowState, Protocol, Transport};
    use time::OffsetDateTime;

    pub(crate) fn detail(path: &str, req: &[(&str, &str)], res: &[(&str, &str)]) -> FlowDetail {
        let hs = |list: &[(&str, &str)]| {
            list.iter()
                .map(|(n, v)| Header {
                    name: (*n).into(),
                    value: v.as_bytes().to_vec(),
                })
                .collect()
        };
        FlowDetail {
            summary: FlowSummary {
                id: FlowId(1),
                seq: 1,
                conn: 1,
                started: OffsetDateTime::UNIX_EPOCH,
                device: "Phone".into(),
                package: None,
                method: "GET".into(),
                scheme: "https".into(),
                host: "api.example.com".into(),
                path: path.into(),
                status: Some(200),
                content_type: None,
                req_size: 0,
                res_size: 0,
                duration_ms: Some(5),
                state: FlowState::Complete,
                transport: Transport::Tcp,
                protocol: Some(Protocol::Http1),
            },
            req_headers: hs(req),
            res_headers: hs(res),
            headers_truncated: false,
            req_body: BodyInfo::default(),
            res_body: BodyInfo::default(),
        }
    }

    /// A stand-in for `aemu_core::has_secret`: looks at the first 4 KiB
    /// only, like the real one.
    fn test_secret(text: &str) -> bool {
        let end = text.len().min(4096);
        let head = text.get(..end).unwrap_or(text);
        head.contains("hunter2") || head.contains("AKIA")
    }

    #[test]
    fn credentials_detected_in_headers_and_body_secrets() {
        for name in [
            "Authorization",
            "proxy-authorization",
            "COOKIE",
            "Set-Cookie",
        ] {
            let on_req = detail("/", &[(name, "x")], &[]);
            let on_res = detail("/", &[], &[(name, "x")]);
            assert!(has_credentials(&on_req, b"", test_secret), "{name}");
            assert!(has_credentials(&on_res, b"", test_secret), "{name}");
        }
        let clean = detail("/a?q=1", &[("Accept", "text/html")], &[("Server", "x")]);
        assert!(!has_credentials(&clean, b"plain body", test_secret));
        // A secret in a header value, the URL or the body.
        let header = detail("/", &[("X-Api-Key", "AKIA0000")], &[]);
        assert!(has_credentials(&header, b"", test_secret));
        let url = detail("/login?pw=hunter2", &[], &[]);
        assert!(has_credentials(&url, b"", test_secret));
        assert!(has_credentials(&clean, b"user=a&pw=hunter2", test_secret));
        // Far past the first 4 KiB of the body, and across a window edge.
        for at in [10_000, 4096 - 3, 3 * 4096 - 2] {
            let mut body = vec![b'x'; at];
            body.extend_from_slice(b"hunter2");
            body.extend_from_slice(&[b'y'; 5000]);
            assert!(has_credentials(&clean, &body, test_secret), "at {at}");
        }
        // Invalid UTF-8 doesn't hide it.
        let mut body = vec![0xff, 0xfe];
        body.extend_from_slice(b"hunter2");
        assert!(has_credentials(&clean, &body, test_secret));
    }

    #[test]
    fn credential_header_names_ignore_case() {
        assert!(is_credential_header("AUTHORIZATION"));
        assert!(is_credential_header("set-cookie"));
        assert!(!is_credential_header("cookies"));
        assert!(!is_credential_header("x-authorization"));
    }

    #[test]
    fn redactor_masks_flagged_headers_path_segments_and_query_values() {
        let r = Redactor {
            mode: CredentialMode::Redact,
            is_secret: &test_secret,
        };
        let d = detail(
            "/u/AKIA1234/x?pw=hunter2&page=2&k=a%20b#frag",
            &[("Cookie", "a=b"), ("X-Key", "AKIA1"), ("Accept", "*/*")],
            &[],
        );
        let values: Vec<String> = d.req_headers.iter().map(|h| r.header_value(h)).collect();
        assert_eq!(values, ["[redacted]", "[redacted]", "*/*"]);
        let url = r.url(&d.summary);
        assert_eq!(
            url,
            "https://api.example.com/u/[redacted]/x?pw=[redacted]&page=2&k=a%20b#frag"
        );
        assert_eq!(
            r.query(&d.summary),
            vec![
                ("pw".to_string(), "[redacted]".to_string()),
                ("page".into(), "2".into()),
                ("k".into(), "a b".into()),
            ]
        );
        let keep = Redactor {
            mode: CredentialMode::Keep,
            is_secret: &test_secret,
        };
        assert_eq!(keep.header_value(&d.req_headers[0]), "a=b");
        assert_eq!(keep.url(&d.summary), d.summary.url());
        assert_eq!(keep.query(&d.summary)[0].1, "hunter2");
        assert!(r.hides_body("x hunter2"));
        assert!(!keep.hides_body("x hunter2"));
    }

    #[test]
    fn odd_urls_and_values_never_panic() {
        let r = Redactor {
            mode: CredentialMode::Redact,
            is_secret: &test_secret,
        };
        for path in [
            "",
            "*",
            "?",
            "?&&==",
            "/%",
            "/%zz?%=%e2%82",
            "host:443",
            "/é?ü=ö",
        ] {
            let d = detail(path, &[], &[]);
            let _ = r.url(&d.summary);
            let _ = r.query(&d.summary);
        }
        let many = format!("/?{}", "a=1&".repeat(5000));
        assert_eq!(r.query(&detail(&many, &[], &[]).summary).len(), MAX_PARAMS);
        let h = Header {
            name: "X".into(),
            value: vec![0xff, b'a', 0],
        };
        assert_eq!(r.header_value(&h), "\u{fffd}a\0");
    }
}
