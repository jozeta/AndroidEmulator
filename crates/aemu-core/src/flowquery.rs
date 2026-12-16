//! The traffic filter: one line of text that filters recorded flows, and
//! the table's sort.
//!
//! Tokens are separated by spaces and all must match (AND); the tokenizer
//! and [`QueryError`] are the Logcat query's:
//!
//! - `word` matches the URL (`scheme://host/path?query`), ignoring case.
//! - `host:x`, `device:x`, `package:x` (the inferred app, `unknown` when
//!   not known), `type:x` (the content type): substring, ignoring case.
//! - `method:get` (exact, ignoring case); `status:404` or a class
//!   `status:4xx`.
//! - `is:error` (the exchange failed in the proxy or upstream),
//!   `is:tls-rejected` (the app refused our certificate).
//! - A leading `-` negates any token; values may be quoted:
//!   `type:"text/html"`.
//!
//! A bad token becomes a [`QueryError`] and is skipped; the rest still
//! applies. Plain substring tests only (no regular expressions).

use crate::logquery::{MAX_QUERY_CHARS, QueryError, Token, tokenize};
use aemu_proxy::{FlowState, FlowSummary};
use std::cmp::Ordering;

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
    Type(String),
    Method(String),
    Status(u16),
    /// The status class: 1 to 5 (`4xx`).
    Class(u16),
    Error,
    TlsRejected,
}

const KEYS: [&str; 7] = [
    "host", "method", "status", "device", "package", "type", "is",
];
/// The keys the filter knows (for its help).
pub const FLOW_QUERY_KEYS: [&str; 7] = KEYS;
/// What `is:` takes.
pub const FLOW_IS_VALUES: [&str; 2] = ["error", "tls-rejected"];

/// The filter's help, made from its keys: `(example, what it does)`, one
/// pair per key, then plain words, negation and quotes.
pub fn flow_query_help() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = KEYS
        .iter()
        .map(|&key| {
            let (example, what) = match key {
                "host" => ("host:api.example.com".to_string(), "text in the host"),
                "method" => ("method:POST".into(), "the request method"),
                "status" => (
                    "status:404  status:4xx".into(),
                    "a status code, or a class of them",
                ),
                "device" => ("device:Pixel".into(), "text in the device's name"),
                "package" => (
                    "package:com.example.app".into(),
                    "the app (inferred: a best guess; unknown when not known)",
                ),
                "type" => ("type:json".into(), "text in the response's content type"),
                "is" => (
                    FLOW_IS_VALUES
                        .iter()
                        .map(|v| format!("is:{v}"))
                        .collect::<Vec<_>>()
                        .join("  "),
                    "failed in the proxy or upstream; the app refused the proxy's certificate",
                ),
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

    /// Whether `s` passes every condition.
    pub fn matches(&self, s: &FlowSummary) -> bool {
        self.conditions.iter().all(|c| c.test.holds(s) != c.negated)
    }
}

/// Whether `field` contains `lower` (already lower case), ignoring case.
fn contains(field: &str, lower: &str) -> bool {
    field.to_lowercase().contains(lower)
}

impl Test {
    fn holds(&self, s: &FlowSummary) -> bool {
        match self {
            Test::Url(v) => contains(&s.url(), v),
            Test::Host(v) => contains(&s.host, v),
            Test::Device(v) => contains(&s.device, v),
            Test::Package(v) => contains(s.package_label(), v),
            Test::Type(v) => s.content_type.as_deref().is_some_and(|t| contains(t, v)),
            Test::Method(v) => s.method.to_lowercase() == *v,
            Test::Status(code) => s.status == Some(*code),
            Test::Class(class) => s.status.is_some_and(|st| st / 100 == *class),
            Test::Error => matches!(s.state, FlowState::Error(_)),
            Test::TlsRejected => s.state == FlowState::TlsRejected,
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

fn keyed(key: &str, value: &str) -> Result<Test, String> {
    let lower = value.to_lowercase();
    Ok(match key {
        "host" => Test::Host(lower),
        "device" => Test::Device(lower),
        "package" => Test::Package(lower),
        "type" => Test::Type(lower),
        "method" => Test::Method(lower),
        "status" => parse_status(value)?,
        "is" => match lower.as_str() {
            "error" => Test::Error,
            "tls-rejected" => Test::TlsRejected,
            _ => return Err(format!("is: is one of {}", FLOW_IS_VALUES.join(", "))),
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
}
