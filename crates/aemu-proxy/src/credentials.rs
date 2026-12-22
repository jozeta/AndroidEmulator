//! Credentials in recorded flows: finding them before an export, and
//! masking them for "Export without credentials" (HAR) and "Copy without
//! credentials" (cURL).
//!
//! The secret rules live once, in `aemu-core` (`has_secret`); this crate
//! can't depend on it, so the check is passed in as `is_secret`. Such a
//! check looks only at the start of the text it gets (4 KiB for
//! `has_secret`), so longer text is checked in overlapping windows.

use crate::flow::{BodyInfo, FlowDetail, FlowSummary, Header};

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

/// Whether a flow carries credentials, that is whether Redact mode would
/// change what goes out of its request: a header on either side that
/// Redact masks (`Authorization`, `Proxy-Authorization`, `Cookie`,
/// `Set-Cookie`, or one `is_secret` flags, raw or percent-decoded), a URL
/// part it masks, or a request body it leaves out. `req_body` is the raw
/// request body (or the part the caller has); a body that is compressed,
/// isn't text, or isn't handed over counts, as it can't be checked.
/// `is_secret` is for example `aemu_core::has_secret`. For a HAR, whose
/// response bodies count too, use `flow_has_credentials`.
pub fn has_credentials(d: &FlowDetail, req_body: &[u8], is_secret: impl Fn(&str) -> bool) -> bool {
    let r = Redactor {
        mode: CredentialMode::Redact,
        is_secret: &is_secret,
    };
    if r.meta_changes(d) {
        return true;
    }
    let present = d.summary.req_size > 0 || d.req_body.len > 0 || !req_body.is_empty();
    if !present {
        return false;
    }
    if is_compressed(&d.req_body) || req_body.is_empty() || req_body.contains(&0) {
        return true;
    }
    match std::str::from_utf8(req_body) {
        Ok(text) => r.flags(text),
        Err(_) => true,
    }
}

/// The flow's URL as "Export without credentials" (HAR Redact) writes it:
/// every path segment, query value and fragment that `is_secret` flags is
/// `[redacted]` (a flagged query name masks the pair). `is_secret` is for
/// example `aemu_core::has_secret`.
pub fn redacted_url(s: &FlowSummary, is_secret: &dyn Fn(&str) -> bool) -> String {
    Redactor {
        mode: CredentialMode::Redact,
        is_secret,
    }
    .url(s)
}

/// A flow's path (with its query and fragment) as [`redacted_url`] writes
/// it: flagged segments, query values of token parameters and flagged
/// pairs and fragments are `[redacted]`.
pub fn redacted_path(path: &str, is_secret: &dyn Fn(&str) -> bool) -> String {
    Redactor {
        mode: CredentialMode::Redact,
        is_secret,
    }
    .path(path)
}

/// [`redacted_path`] that also masks the values of query pairs whose
/// (decoded, case kept) name `also` flags, and every query value and
/// fragment (raw, as sent) that `also_value` flags. The export uses
/// [`redacted_path`]; the AI connection passes its wider checks.
pub fn redacted_path_with(
    path: &str,
    is_secret: &dyn Fn(&str) -> bool,
    also: &dyn Fn(&str) -> bool,
    also_value: &dyn Fn(&str) -> bool,
) -> String {
    Redactor {
        mode: CredentialMode::Redact,
        is_secret,
    }
    .path_with(path, also, also_value)
}

/// A host as [`redacted_url`] writes it: without user info before `@`
/// (a loaded session may keep it).
pub fn strip_user_info(host: &str) -> &str {
    host.rsplit_once('@').map_or(host, |(_, h)| h)
}

/// A header's value as "Export without credentials" writes it, and more:
/// `[redacted]` for a credential header or a flagged value; otherwise a
/// value that is one absolute URL (`scheme://…` or `//…`) loses its user
/// info and has its path, query and fragment masked as
/// [`redacted_path_with`] masks them; any other value is masked as a path
/// first (a relative URL's query), then every URL in the result loses its
/// user info the same way.
pub fn redacted_header_value(
    h: &Header,
    is_secret: &dyn Fn(&str) -> bool,
    also: &dyn Fn(&str) -> bool,
    also_value: &dyn Fn(&str) -> bool,
) -> String {
    let r = Redactor {
        mode: CredentialMode::Redact,
        is_secret,
    };
    let value = r.header_value(h);
    if value == REDACTED {
        return value;
    }
    if is_one_url(&value) {
        return redact_urls(&r, &value, also, also_value).unwrap_or(value);
    }
    let masked = r.path_with(&value, also, also_value);
    redact_urls(&r, &masked, also, also_value).unwrap_or(masked)
}

/// Whether `value` is one absolute URL: `scheme://…` or `//…`, with no
/// whitespace.
pub fn is_one_url(value: &str) -> bool {
    if value.is_empty() || value.contains(char::is_whitespace) {
        return false;
    }
    if value.starts_with("//") {
        return true;
    }
    value.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// A form-urlencoded body with its pairs masked as [`redacted_path`] masks
/// a query, and the value of any pair whose (decoded) name `also` flags.
pub fn redacted_form_body(
    text: &str,
    is_secret: &dyn Fn(&str) -> bool,
    also: &dyn Fn(&str) -> bool,
) -> String {
    let r = Redactor {
        mode: CredentialMode::Redact,
        is_secret,
    };
    text.split('&')
        .map(|pair| r.pair_text(pair, also, &|_| false))
        .collect::<Vec<_>>()
        .join("&")
}

/// `text` with every URL in it (`scheme://…` or a `//…` at a word's
/// start) rewritten: everything up to the last `@` of its authority
/// dropped, and its path, query and fragment masked as
/// [`Redactor::path_with`] masks them (URLs inside those too). A URL ends
/// at whitespace, and at a quote or `>` only when that quote or `<` opened
/// it. `None` when there is no URL.
fn redact_urls(
    r: &Redactor<'_>,
    text: &str,
    also: &dyn Fn(&str) -> bool,
    also_value: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut search = 0;
    let mut found = false;
    while let Some(rel) = text.get(search..).and_then(|t| t.find("//")) {
        let at = search + rel;
        let before = text.get(..at).unwrap_or_default();
        let start = if let Some(s) = before.strip_suffix(':') {
            let begin = s
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                .map_or(0, |p| p + 1);
            let scheme = s.get(begin..).unwrap_or_default();
            scheme
                .starts_with(|c: char| c.is_ascii_alphabetic())
                .then_some(begin)
        } else if before.is_empty()
            || before
                .ends_with(|c: char| c.is_whitespace() || matches!(c, '<' | '"' | '\'' | '=' | '('))
        {
            Some(at)
        } else {
            None
        };
        // Not a URL's start (`a//b`, `1a://`): look further on.
        let Some(start) = start else {
            search = at + 2;
            continue;
        };
        // The closing character of whatever opened the URL.
        let closer = match text.get(..start).and_then(|t| t.chars().next_back()) {
            Some('<') => Some('>'),
            Some('"') => Some('"'),
            Some('\'') => Some('\''),
            _ => None,
        };
        let body = at + 2;
        let end = text
            .get(body..)
            .and_then(|t| t.find(|c: char| c.is_whitespace() || Some(c) == closer))
            .map_or(text.len(), |e| body + e);
        let url = text.get(body..end).unwrap_or_default();
        let auth_end = url.find(['/', '?', '#']).unwrap_or(url.len());
        let authority = url.get(..auth_end).unwrap_or_default();
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let rest = r.path_with(url.get(auth_end..).unwrap_or_default(), also, also_value);
        let rest = redact_urls(r, &rest, also, also_value).unwrap_or(rest);
        out.push_str(text.get(copied..body).unwrap_or_default());
        out.push_str(host);
        out.push_str(&rest);
        copied = end;
        search = end;
        found = true;
    }
    if !found {
        return None;
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    Some(out)
}

/// Query parameter names that carry a password or client secret (compared
/// in lower case, with `-` read as `_`). The one list: Redact mode masks
/// their values (they are token parameters too), and the findings report
/// them as credentials in the URL.
pub const PASSWORD_PARAMS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "client_secret",
];

/// Query parameter names that carry a token, key or session id (compared
/// in lower case, with `-` read as `_`); [`PASSWORD_PARAMS`] count too.
const TOKEN_PARAMS: &[&str] = &[
    "access_token",
    "accesstoken",
    "id_token",
    "refresh_token",
    "token",
    "auth_token",
    "authtoken",
    "auth",
    "authorization",
    "bearer",
    "jwt",
    "api_key",
    "apikey",
    "session",
    "session_id",
    "sessionid",
    "sid",
    "jsessionid",
    "phpsessid",
];

/// Whether a (percent-decoded) query parameter name carries a token, key
/// or session id by its name alone. Redact mode masks such a parameter's
/// value at any length; the findings report it as a token in the URL.
pub fn is_token_param(name: &str) -> bool {
    is_password_param(name) || in_list(TOKEN_PARAMS, name)
}

/// Whether a (percent-decoded) query parameter name carries a password
/// ([`PASSWORD_PARAMS`]).
pub fn is_password_param(name: &str) -> bool {
    in_list(PASSWORD_PARAMS, name)
}

/// Whether `name` is in `list` (lower case, `-` read as `_`).
fn in_list(list: &[&str], name: &str) -> bool {
    let name = name.trim();
    list.iter().any(|t| {
        t.len() == name.len()
            && t.bytes().zip(name.bytes()).all(|(t, n)| {
                let n = if n == b'-' {
                    b'_'
                } else {
                    n.to_ascii_lowercase()
                };
                t == n
            })
    })
}

/// Whether a body is stored compressed (a `Content-Encoding` other than
/// `identity`): its raw bytes can't be checked for credentials.
pub(crate) fn is_compressed(info: &BodyInfo) -> bool {
    info.encoding
        .as_deref()
        .map(str::trim)
        .is_some_and(|e| !e.is_empty() && !e.eq_ignore_ascii_case("identity"))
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
            && (is_credential_header(&h.name)
                || self.flags(&format!("{}: {value}", h.name))
                || self.flags(&format!("{}: {}", h.name, percent_decode(&value, true))))
        {
            return REDACTED.to_owned();
        }
        value
    }

    /// Whether Redact mode changes the URL or a header of `d`.
    pub(crate) fn meta_changes(&self, d: &FlowDetail) -> bool {
        self.url(&d.summary) != d.summary.url()
            || d.req_headers
                .iter()
                .chain(&d.res_headers)
                .any(|h| self.header_value(h) != String::from_utf8_lossy(&h.value))
    }

    /// Whether `text` is flagged, raw or percent-decoded.
    fn flags_either(&self, text: &str) -> bool {
        self.flags(text) || self.flags(&percent_decode(text, true))
    }

    /// How Redact mode treats a query or cookie pair (raw, as sent):
    /// `(mask the name, mask the value)`. A flagged name masks both; a
    /// value flagged alone or as `name=value`, or any non-empty value of a
    /// token parameter ([`is_token_param`]), masks the value.
    fn pair_mask(&self, name: &str, value: Option<&str>) -> (bool, bool) {
        if !self.redacting() {
            return (false, false);
        }
        if self.flags_either(name) {
            return (true, true);
        }
        let value_flagged = value.is_some_and(|v| {
            (!v.is_empty() && is_token_param(&percent_decode(name, true)))
                || self.flags_either(v)
                || self.flags(&format!("{name}={v}"))
                || self.flags(&format!(
                    "{}={}",
                    percent_decode(name, true),
                    percent_decode(v, true)
                ))
        });
        (false, value_flagged)
    }

    /// A cookie's name and value for the HAR `cookies` array: in Redact
    /// mode the value is always `[redacted]` (the header is a credential),
    /// and a flagged name too.
    pub(crate) fn cookie(&self, name: &str, value: &str) -> (String, String) {
        if !self.redacting() {
            return (name.to_owned(), value.to_owned());
        }
        let (mask_name, _) = self.pair_mask(name, None);
        let name = if mask_name { REDACTED } else { name };
        (name.to_owned(), REDACTED.to_owned())
    }

    /// The flow's URL; in Redact mode without user info before the host, and
    /// every path segment, query value and
    /// fragment that `is_secret` flags (raw or percent-decoded; a query
    /// value alone or as `name=value`) is `[redacted]`, and a query pair
    /// whose name is flagged becomes `[redacted]=[redacted]`.
    pub(crate) fn url(&self, s: &FlowSummary) -> String {
        if !self.redacting() {
            return s.url();
        }
        let summary = FlowSummary {
            path: self.path(&s.path),
            host: strip_user_info(&s.host).to_owned(),
            ..s.clone()
        };
        summary.url()
    }

    /// A path with its query and fragment as [`url`](Self::url) writes it.
    fn path(&self, path: &str) -> String {
        self.path_with(path, &|_| false, &|_| false)
    }

    /// One `name=value` pair (or bare name) of a query or form as Redact
    /// mode writes it, the value also masked when `also` flags the decoded
    /// name or `also_value` the raw value. The name keeps its case and
    /// separators (`newPassword`, `otp-code`): `also` judges them itself.
    fn pair_text(
        &self,
        pair: &str,
        also: &dyn Fn(&str) -> bool,
        also_value: &dyn Fn(&str) -> bool,
    ) -> String {
        let (n, v) = match pair.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (pair, None),
        };
        let (mask_name, mask_value) = self.pair_mask(n, v);
        let named = || also(&percent_decode(n, true));
        let mask_value = mask_value
            || (self.redacting()
                && v.is_some_and(|v| !v.is_empty())
                && (named() || v.is_some_and(also_value)));
        // A name that `also_value` flags is masked whole when it is bare or
        // more than a plain field name (an encoded pair such as
        // `password%3Dx`, with a value or without). A plain name
        // (`error.code`, `user[pin]`) is judged by `also` alone.
        let plain_name = n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'));
        let mask_name =
            mask_name || (self.redacting() && (v.is_none() || !plain_name) && also_value(n));
        match ((mask_name, mask_value), v) {
            ((true, _), Some(_)) => format!("{REDACTED}={REDACTED}"),
            ((true, _), None) => REDACTED.to_owned(),
            ((false, true), _) => format!("{n}={REDACTED}"),
            _ => pair.to_owned(),
        }
    }

    /// [`path`](Self::path) with the values of query pairs whose name
    /// `also` flags masked too, and every query value and fragment that
    /// `also_value` flags.
    fn path_with(
        &self,
        path: &str,
        also: &dyn Fn(&str) -> bool,
        also_value: &dyn Fn(&str) -> bool,
    ) -> String {
        if !self.redacting() {
            return path.to_owned();
        }
        let (path, query, fragment) = split_path(path);
        let mask = |part: &str| -> String {
            if self.flags(part) || self.flags(&percent_decode(part, false)) {
                REDACTED.to_owned()
            } else {
                part.to_owned()
            }
        };
        // A path segment that `also_value` flags (`%3Fpin%3D4711`) too.
        let segment = |part: &str| -> String {
            if !part.is_empty() && also_value(part) {
                REDACTED.to_owned()
            } else {
                mask(part)
            }
        };
        let mut out = path.split('/').map(segment).collect::<Vec<_>>().join("/");
        if let Some(q) = query {
            out.push('?');
            let pairs: Vec<String> = q
                .split('&')
                .map(|pair| self.pair_text(pair, also, also_value))
                .collect();
            out.push_str(&pairs.join("&"));
        }
        if let Some(f) = fragment {
            out.push('#');
            if also_value(f) {
                out.push_str(REDACTED);
            } else {
                out.push_str(&mask(f));
            }
        }
        out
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
            .map(|pair| {
                let (n, v) = match pair.split_once('=') {
                    Some((n, v)) => (n, Some(v)),
                    None => (pair, None),
                };
                match (self.pair_mask(n, v), v) {
                    ((true, _), Some(_)) => (REDACTED.to_owned(), REDACTED.to_owned()),
                    // A bare word: masked whole, like in the URL.
                    ((true, _), None) => (REDACTED.to_owned(), String::new()),
                    ((false, true), _) => (percent_decode(n, true), REDACTED.to_owned()),
                    (_, v) => (
                        percent_decode(n, true),
                        percent_decode(v.unwrap_or(""), true),
                    ),
                }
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
    use crate::flow::{BodyInfo, EditMark, FlowId, FlowState, Origin, Protocol, Transport};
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
                origin: Origin::Device,
                req_edit: EditMark::default(),
                res_edit: EditMark::default(),
                app_source: crate::flow::AppSource::Inferred,
                ws_messages: 0,
            },
            req_headers: hs(req),
            res_headers: hs(res),
            headers_truncated: false,
            req_body: BodyInfo::default(),
            res_body: BodyInfo::default(),
            req_original: None,
            res_original: None,
            rules_applied: vec![],
            req_hold: None,
            res_hold: None,
            trailers: vec![],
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
    fn redacted_url_masks_session_ids_and_short_tokens() {
        let never = |_: &str| false;
        let d = detail(
            "/cb?sid=abc&token=abc12&PHPSESSID=x9&Session-Id=7&page=2&jwt=q&empty=&sid=",
            &[],
            &[],
        );
        assert_eq!(
            redacted_url(&d.summary, &never),
            "https://api.example.com/cb?sid=[redacted]&token=[redacted]&PHPSESSID=[redacted]\
             &Session-Id=[redacted]&page=2&jwt=[redacted]&empty=&sid="
        );
        for name in [
            "access_token",
            "Access-Token",
            "api%5Fkey",
            "JSESSIONID",
            "auth",
            "pwd",
        ] {
            assert!(is_token_param(&percent_decode(name, true)), "{name}");
        }
        for name in ["page", "q", "sidebar", "tokens_left"] {
            assert!(!is_token_param(name), "{name}");
        }
    }

    #[test]
    fn path_host_and_header_parts_match_the_redacted_url() {
        let never = |_: &str| false;
        let path = "/cb?code=abc123&session=opaque#f";
        assert_eq!(
            redacted_path(path, &never),
            "/cb?code=abc123&session=[redacted]#f"
        );
        let d = detail(path, &[], &[]);
        assert!(redacted_url(&d.summary, &never).ends_with(&redacted_path(path, &never)));
        assert_eq!(strip_user_info("u:pw@api.example.com"), "api.example.com");
        assert_eq!(strip_user_info("api.example.com"), "api.example.com");
        let h = |name: &str, value: &str| Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        };
        assert_eq!(
            redacted_header_value(
                &h("Location", "/next?sid=opaque&x=1"),
                &never,
                &never,
                &never
            ),
            "/next?sid=[redacted]&x=1"
        );
        assert_eq!(
            redacted_header_value(&h("Authorization", "Bearer x"), &never, &never, &never),
            REDACTED
        );
        assert_eq!(
            redacted_header_value(&h("Accept", "text/html"), &never, &never, &never),
            "text/html"
        );
    }

    #[test]
    fn header_urls_lose_user_info_with_or_without_a_query() {
        let never = |_: &str| false;
        let h = |value: &str| Header {
            name: "Location".into(),
            value: value.as_bytes().to_vec(),
        };
        for (value, want) in [
            ("https://user:pa55@10.0.2.2/next", "https://10.0.2.2/next"),
            ("http://admin:pw@localhost:8080/", "http://localhost:8080/"),
            (
                "https://me:x@intranet/a?sid=s1&q=1",
                "https://intranet/a?sid=[redacted]&q=1",
            ),
            (
                "ftp://alice@files.example.com/f",
                "ftp://files.example.com/f",
            ),
            ("//u:p@cdn.example.com/x#y", "//cdn.example.com/x#y"),
            ("https://a@b:c@host/", "https://host/"),
            ("https://example.com/plain", "https://example.com/plain"),
            ("/relative/path", "/relative/path"),
        ] {
            assert_eq!(
                redacted_header_value(&h(value), &never, &never, &never),
                want,
                "{value}"
            );
        }
        // A URL inside a longer value (`Link`, `Refresh`).
        let link = Header {
            name: "Link".into(),
            value: b"<https://u:pw@api.example.com/n?token=t1>; rel=next".to_vec(),
        };
        // Not one URL: the whole value is masked as a path first, so the
        // query value takes the rest of the value with it.
        assert_eq!(
            redacted_header_value(&link, &never, &never, &never),
            "<https://api.example.com/n?token=[redacted]"
        );
        // Masking between and around URLs (fix round 2, I1).
        for (value, want) in [
            (
                "/cb?token=t1&next=https://a.example/",
                "/cb?token=[redacted]&next=https://a.example/",
            ),
            (
                "/login?session=x&next=https://u:p@host/",
                "/login?session=[redacted]&next=https://host/",
            ),
            // A quote no one opened doesn't end the URL.
            (
                "https://h/cb?q='x'&token=t1",
                "https://h/cb?q='x'&token=[redacted]",
            ),
            // One that did, does.
            ("'https://u:p@h/a' and more", "'https://h/a' and more"),
        ] {
            assert_eq!(
                redacted_header_value(&h(value), &never, &never, &never),
                want,
                "{value}"
            );
        }
        // Extra names (MCP's): masked in paths and header URLs alike.
        let also = |name: &str| name == "code" || name == "pin";
        assert_eq!(
            redacted_path_with("/cb?code=c1&pin=1&q=2", &never, &also, &never),
            "/cb?code=[redacted]&pin=[redacted]&q=2"
        );
        assert_eq!(
            redacted_header_value(&h("https://h/cb?code=c1&x=1"), &never, &also, &never),
            "https://h/cb?code=[redacted]&x=1"
        );
        assert_eq!(
            redacted_path("/cb?code=c1", &never),
            "/cb?code=c1",
            "the export's masking is unchanged"
        );
        // A value check (MCP's): query values and fragments it flags.
        let value = |v: &str| v.contains("%3D");
        assert_eq!(
            redacted_path_with("/cb?next=%2Fx%3Fp%3Dy&q=2#a%3Db", &never, &never, &value),
            "/cb?next=[redacted]&q=2#[redacted]"
        );
        assert_eq!(
            redacted_header_value(&h("https://h/cb?next=a%3Db&x=1"), &never, &never, &value),
            "https://h/cb?next=[redacted]&x=1"
        );
        assert_eq!(
            redacted_path("/cb?next=a%3Db", &never),
            "/cb?next=a%3Db",
            "the export's masking is unchanged"
        );
        // A URL inside another's query loses its user info too.
        assert_eq!(
            redacted_header_value(
                &h("https://a.example/x?next=https://u:p@b.example/"),
                &never,
                &never,
                &never
            ),
            "https://a.example/x?next=https://b.example/"
        );
        // Odd values never panic.
        for odd in [
            "://",
            "a://",
            "//",
            "x:// @",
            "1a://b",
            "é://ü@ö/ä?ß#",
            "<//>",
            "h://@",
            "h://a@",
            "https://u:p@",
            "//@//@//@",
        ] {
            let _ = redacted_header_value(&h(odd), &never, &never, &never);
        }
    }

    #[test]
    fn form_bodies_are_masked_by_name() {
        let never = |_: &str| false;
        let extra = |name: &str| name == "pin" || name == "code";
        assert_eq!(
            redacted_form_body(
                "user=bob&pass=abc12&pwd=p&pin=1&code=c&session=s&sid=d&n=%2F",
                &never,
                &extra
            ),
            "user=bob&pass=[redacted]&pwd=[redacted]&pin=[redacted]&code=[redacted]\
             &session=[redacted]&sid=[redacted]&n=%2F"
        );
        assert_eq!(
            redacted_form_body("Pass+Word=x&a", &never, &extra),
            "Pass+Word=x&a"
        );
        assert_eq!(
            redacted_form_body("pass%77ord=x", &never, &extra),
            "pass%77ord=[redacted]"
        );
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

    fn redact() -> Redactor<'static> {
        Redactor {
            mode: CredentialMode::Redact,
            is_secret: &test_secret,
        }
    }

    /// What Redact mode changes in the URL or the headers.
    fn redaction_changes(d: &FlowDetail) -> bool {
        let r = redact();
        r.url(&d.summary) != d.summary.url()
            || d.req_headers
                .iter()
                .chain(&d.res_headers)
                .any(|h| r.header_value(h) != String::from_utf8_lossy(&h.value))
    }

    #[test]
    fn has_credentials_is_true_whenever_redact_changes_the_output() {
        let cases = [
            // Percent-encoded secrets in a path segment, a query value, a
            // query name and the fragment.
            detail("/a/hunt%65r2/b", &[], &[]),
            detail("/v1/login?k=hunt%65r2", &[], &[]),
            detail("/v1/login?hunt%65r2=1", &[], &[]),
            detail("/x#hunt%65r2", &[], &[]),
            // A percent-encoded secret in a header (Referer, Location).
            detail("/", &[("Referer", "https://a/cb?t=hunt%65r2")], &[]),
            detail("/", &[], &[("Location", "/cb?t=hunt%65r2")]),
            detail("/clean?q=1", &[("Accept", "*/*")], &[("Server", "x")]),
        ];
        for d in &cases {
            assert_eq!(
                has_credentials(d, b"", test_secret),
                redaction_changes(d),
                "{:?}",
                d.summary.path
            );
        }
        assert!(!has_credentials(&cases[6], b"", test_secret));
        assert!(
            cases[..6]
                .iter()
                .all(|d| has_credentials(d, b"", test_secret))
        );
    }

    #[test]
    fn has_credentials_counts_bodies_that_cant_be_checked() {
        let mut d = detail("/", &[], &[]);
        d.summary.req_size = 20;
        d.req_body.len = 20;
        // Compressed: its text can't be checked.
        d.req_body.encoding = Some("gzip".into());
        assert!(has_credentials(&d, &[0x1f, 0x8b, 8, 0], test_secret));
        d.req_body.encoding = Some("identity".into());
        assert!(!has_credentials(&d, b"plain text", test_secret));
        // Not text (Redact mode leaves it out).
        assert!(has_credentials(&d, &[0xff, 0x00, 0x9b], test_secret));
        // There but not handed over.
        assert!(has_credentials(&d, b"", test_secret));
    }

    #[test]
    fn flagged_names_mask_the_whole_pair() {
        let r = redact();
        let d = detail("/p?hunter2=x&a=1&hunt%65r2=y&AKIA", &[], &[]);
        assert_eq!(
            r.url(&d.summary),
            "https://api.example.com/p?[redacted]=[redacted]&a=1&[redacted]=[redacted]&[redacted]"
        );
        assert_eq!(
            r.query(&d.summary),
            vec![
                ("[redacted]".to_string(), "[redacted]".to_string()),
                ("a".into(), "1".into()),
                ("[redacted]".into(), "[redacted]".into()),
                ("[redacted]".into(), String::new()),
            ]
        );
        assert_eq!(
            r.cookie("hunt%65r2", "v"),
            ("[redacted]".to_string(), "[redacted]".to_string())
        );
        assert_eq!(
            r.cookie("sid", "v"),
            ("sid".to_string(), "[redacted]".to_string())
        );
        let keep = Redactor {
            mode: CredentialMode::Keep,
            is_secret: &test_secret,
        };
        assert_eq!(
            keep.cookie("hunter2", "v"),
            ("hunter2".to_string(), "v".to_string())
        );
    }
}
