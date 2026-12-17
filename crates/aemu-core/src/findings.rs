//! Passive finding checks: what one completed flow shows about the app or
//! its server, read from the flow's URL, headers and bodies (as the
//! analysis reads them, at most 1 MiB a side). Nothing is sent or changed.
//!
//! A [`Finding`] holds no matched text: its kind, the side, where it was
//! (the URL, a query parameter, header or cookie name, or the body) and the
//! id of the rule that matched. Names are cut to 64 characters and made
//! plain; a name the secret rules flag is `[redacted]`. Every check runs in
//! linear time on bounded input; malformed input is ignored, never a panic.
//!
//! The [`Findings`] worker checks every completed flow of the store shown
//! once, in batches on blocking workers (never on the command loop), and
//! publishes a [`FindingsSnapshot`] tagged with the store's epoch (a cleared
//! or another store starts over). [`findings_report`] writes them as
//! Markdown without any value.

use crate::analysis::{AnalysisBody, body_with_info};
use crate::flowquery::FindingTag;
use crate::proxy::Shown;
use crate::secrets;
use aemu_proxy::{FlowDetail, FlowId, FlowState, FlowStore, FlowSummary, Header, REDACTED, Side};
use base64::Engine as _;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// At most this many findings are kept per flow (the most severe first).
pub const MAX_FINDINGS_PER_FLOW: usize = 32;

/// How serious a finding is, least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    /// The severity as a word (shown as text, not by colour alone).
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
        }
    }
}

/// What a check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FindingKind {
    Secret,
    Cleartext,
    TokenInUrl,
    JwtAlgNone,
    JwtNoExpiry,
    VerboseError,
    ServerVersion,
    CookieNoSecure,
    CookieNoHttpOnly,
    CookieSameSiteNoneInsecure,
    CorsAnyWithCredentials,
    CorsReflectedWithCredentials,
    CorsNullOrigin,
    GraphqlIntrospection,
}

impl FindingKind {
    /// Every kind, in the order the Findings view lists them.
    pub const ALL: [FindingKind; 14] = [
        FindingKind::Secret,
        FindingKind::Cleartext,
        FindingKind::TokenInUrl,
        FindingKind::JwtAlgNone,
        FindingKind::JwtNoExpiry,
        FindingKind::VerboseError,
        FindingKind::ServerVersion,
        FindingKind::CookieNoSecure,
        FindingKind::CookieNoHttpOnly,
        FindingKind::CookieSameSiteNoneInsecure,
        FindingKind::CorsAnyWithCredentials,
        FindingKind::CorsReflectedWithCredentials,
        FindingKind::CorsNullOrigin,
        FindingKind::GraphqlIntrospection,
    ];

    /// The kind's id in kebab case (the `finding:` filter value).
    pub fn id(self) -> &'static str {
        match self {
            FindingKind::Secret => "secret",
            FindingKind::Cleartext => "cleartext",
            FindingKind::TokenInUrl => "token-in-url",
            FindingKind::JwtAlgNone => "jwt-alg-none",
            FindingKind::JwtNoExpiry => "jwt-no-expiry",
            FindingKind::VerboseError => "verbose-error",
            FindingKind::ServerVersion => "server-version",
            FindingKind::CookieNoSecure => "cookie-no-secure",
            FindingKind::CookieNoHttpOnly => "cookie-no-httponly",
            FindingKind::CookieSameSiteNoneInsecure => "cookie-samesite-none-insecure",
            FindingKind::CorsAnyWithCredentials => "cors-any-with-credentials",
            FindingKind::CorsReflectedWithCredentials => "cors-reflected-with-credentials",
            FindingKind::CorsNullOrigin => "cors-null-origin",
            FindingKind::GraphqlIntrospection => "graphql-introspection",
        }
    }

    /// The kind whose [`id`](Self::id) is `id`.
    pub fn from_id(id: &str) -> Option<FindingKind> {
        FindingKind::ALL.into_iter().find(|k| k.id() == id)
    }

    /// A short title.
    pub fn title(self) -> &'static str {
        match self {
            FindingKind::Secret => "Secret or personal data",
            FindingKind::Cleartext => "Cleartext HTTP",
            FindingKind::TokenInUrl => "Token in the URL",
            FindingKind::JwtAlgNone => "JWT with alg none",
            FindingKind::JwtNoExpiry => "JWT without expiry",
            FindingKind::VerboseError => "Verbose error",
            FindingKind::ServerVersion => "Server version revealed",
            FindingKind::CookieNoSecure => "Cookie without Secure",
            FindingKind::CookieNoHttpOnly => "Cookie without HttpOnly",
            FindingKind::CookieSameSiteNoneInsecure => "SameSite=None cookie without Secure",
            FindingKind::CorsAnyWithCredentials => "CORS any origin with credentials",
            FindingKind::CorsReflectedWithCredentials => "CORS reflected origin with credentials",
            FindingKind::CorsNullOrigin => "CORS allows the null origin",
            FindingKind::GraphqlIntrospection => "GraphQL introspection answered",
        }
    }

    /// What to check or change.
    pub fn advice(self) -> &'static str {
        match self {
            FindingKind::Secret => {
                "A key or credential is in the traffic. A provider or private key (High) is \
                 often hard-coded in the app; a password, bearer token or JWT (Info) is expected \
                 in logins. Check whether it belongs there."
            }
            FindingKind::Cleartext => {
                "The request went over plain HTTP: anyone on the network can read and change it. \
                 Use HTTPS."
            }
            FindingKind::TokenInUrl => {
                "A token or key is in the URL, where it ends up in logs, proxies and history. \
                 Send it in a header or the body instead."
            }
            FindingKind::JwtAlgNone => {
                "A JSON Web Token says it is not signed (alg none). If the server accepts it, \
                 anyone can forge tokens. Check that the server refuses unsigned tokens."
            }
            FindingKind::JwtNoExpiry => {
                "A JSON Web Token has no exp claim, so it stays valid until the key changes. \
                 Give tokens a short lifetime."
            }
            FindingKind::VerboseError => {
                "The response shows a stack trace or a database error, which tells an attacker \
                 about the code and its queries. Show a generic error instead."
            }
            FindingKind::ServerVersion => {
                "A Server or X-Powered-By header names a software version, which helps match \
                 known vulnerabilities. Leave the version out."
            }
            FindingKind::CookieNoSecure => {
                "A cookie set over HTTPS lacks the Secure attribute, so it can also be sent over \
                 plain HTTP. Add Secure."
            }
            FindingKind::CookieNoHttpOnly => {
                "A cookie lacks HttpOnly, so scripts in a web view can read it. Add HttpOnly \
                 unless scripts need it."
            }
            FindingKind::CookieSameSiteNoneInsecure => {
                "A cookie has SameSite=None without Secure; browsers reject it, and it would be \
                 sent cross-site over plain HTTP. Add Secure."
            }
            FindingKind::CorsAnyWithCredentials => {
                "Browsers refuse this combination; the server is misconfigured."
            }
            FindingKind::CorsReflectedWithCredentials => {
                "The server echoes another site's Origin and allows credentials, so that site \
                 may read signed-in responses. Check in the Repeater whether any origin is \
                 accepted; allow only known origins."
            }
            FindingKind::CorsNullOrigin => {
                "Access-Control-Allow-Origin is null, which sandboxed pages and local files can \
                 claim (Medium when credentials are allowed too). Don't allow the null origin."
            }
            FindingKind::GraphqlIntrospection => {
                "The GraphQL server answered an introspection query, so its whole schema is \
                 readable. Turn introspection off in production."
            }
        }
    }

    /// The highest severity a finding of this kind can have. A finding's
    /// own severity ([`Finding::severity`]) can be lower: a generic secret
    /// rule is Info, and a `null` origin without credentials is Low.
    pub fn severity(self) -> Severity {
        match self {
            FindingKind::Secret
            | FindingKind::JwtAlgNone
            | FindingKind::CorsReflectedWithCredentials => Severity::High,
            FindingKind::Cleartext | FindingKind::TokenInUrl | FindingKind::CorsNullOrigin => {
                Severity::Medium
            }
            FindingKind::VerboseError
            | FindingKind::CookieNoSecure
            | FindingKind::CookieNoHttpOnly
            | FindingKind::CookieSameSiteNoneInsecure
            | FindingKind::GraphqlIntrospection => Severity::Low,
            FindingKind::JwtNoExpiry
            | FindingKind::ServerVersion
            | FindingKind::CorsAnyWithCredentials => Severity::Info,
        }
    }
}

/// Where in the flow a finding is. Names only, never values: cut to 64
/// characters and made plain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Where {
    Url,
    Query(String),
    Header(String),
    Cookie(String),
    Body,
}

/// One finding on a flow. Holds no matched text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    pub kind: FindingKind,
    pub side: Side,
    pub at: Where,
    /// The id of the rule that matched (a secret rule's id, or the check's).
    pub rule: &'static str,
}

impl Finding {
    /// How serious this finding is: a secret by its rule's class, a `null`
    /// origin by whether credentials are allowed, otherwise its kind's.
    pub fn severity(&self) -> Severity {
        match (self.kind, self.rule) {
            (FindingKind::Secret, rule) => secret_severity(rule).unwrap_or(Severity::High),
            (FindingKind::CorsNullOrigin, NULL_ORIGIN) => Severity::Low,
            (kind, _) => kind.severity(),
        }
    }
}

/// A secret rule's severity by its class: provider and private keys are
/// High, generic credential patterns (expected in logins) Info, and email
/// addresses are no finding (`None`). A rule not listed here counts as a
/// key (High).
fn secret_severity(rule: &str) -> Option<Severity> {
    match rule {
        "email" => None,
        "password" | "bearer" | "jwt" => Some(Severity::Info),
        _ => Some(Severity::High),
    }
}

/// Whether a secret rule's hit is a finding at all.
fn is_reported(rule: &str) -> bool {
    secret_severity(rule).is_some()
}

/// The rule id of a `null` origin without credentials (Low).
const NULL_ORIGIN: &str = "cors-null-origin";
/// The rule id of a `null` origin with credentials (Medium).
const NULL_ORIGIN_CREDENTIALS: &str = "cors-null-origin-credentials";

/// At most this many findings of one kind are kept per flow, so one kind
/// can't crowd the others out.
const MAX_PER_KIND: usize = 8;

/// The findings of one completed flow, the most severe first, at most
/// [`MAX_FINDINGS_PER_FLOW`]. `req_body` and `res_body` are the bodies as
/// the analysis reads them (`analysis::body_for_analysis`); an unsearchable
/// body is skipped.
pub fn check_flow(
    d: &FlowDetail,
    req_body: &AnalysisBody,
    res_body: &AnalysisBody,
) -> Vec<Finding> {
    let mut c = Collector::default();
    let s = &d.summary;
    let req_text = req_body.search_text();
    let res_text = res_body.search_text();
    let req_text = req_text.as_deref();
    let res_text = res_text.as_deref();
    let sides = [
        (Side::Request, &d.req_headers),
        (Side::Response, &d.res_headers),
    ];
    let bodies = [(Side::Request, req_text), (Side::Response, res_text)];

    // The collector gathers every candidate, then sorts by severity and
    // only then keeps MAX_PER_KIND of each kind and MAX_FINDINGS_PER_FLOW.
    for (side, headers) in sides {
        for h in headers.iter().take(MAX_HEADERS) {
            let value = String::from_utf8_lossy(&h.value);
            jwt_checks(&value, side, || Where::Header(plain_name(&h.name)), &mut c);
        }
    }
    for (side, text) in bodies {
        if let Some(text) = text {
            jwt_checks(text, side, || Where::Body, &mut c);
        }
    }
    url_checks(s, &mut c);
    cleartext(s, &mut c);
    cors(d, &mut c);
    for (side, headers) in sides {
        header_secrets(headers, side, &mut c);
    }
    for (side, text) in bodies {
        if let Some(text) = text {
            for rule in secrets::rule_ids_in(text) {
                if is_reported(rule) {
                    c.add(FindingKind::Secret, side, Where::Body, rule);
                }
            }
        }
    }
    if let Some(text) = res_text {
        verbose_errors(text, &mut c);
    }
    graphql(s, req_text, res_text, &mut c);
    cookies(d, &mut c);
    server_version(&d.res_headers, &mut c);
    c.finish()
}

/// Header names, query parameter names and cookie names are cut to this
/// many characters.
const NAME_LIMIT: usize = 64;
/// At most this many headers per side are checked.
const MAX_HEADERS: usize = 256;
/// At most this many query parameters are checked.
const MAX_PARAMS: usize = 1000;
/// At most this many cookie attributes are read per cookie.
const MAX_ATTRS: usize = 64;
/// At most this many JWTs are read per place (a header, the URL, a body).
const MAX_JWTS: usize = 16;
/// At most this many JWT-like matches are tried per place (most may not
/// decode; only readable ones count toward [`MAX_JWTS`]).
const MAX_JWT_TRIES: usize = 64;
/// A JWT's header is read only when it decodes to at most this many bytes.
const MAX_JWT_HEADER: usize = 4096;
/// Its payload, likewise.
const MAX_JWT_PAYLOAD: usize = 16 * 1024;
/// Compiled-size limit per regex.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// What a JWT looks like (header and payload start with `{"`).
const JWT_PATTERN: &str = r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*";

/// Verbose-error patterns and their rule ids, in one `RegexSet`.
const VERBOSE_ERRORS: &[(&str, &str)] = &[
    (
        "java-stack-trace",
        r"at ([A-Za-z0-9_.$-]+/)*[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$<>][A-Za-z0-9_$<>-]*)+\(([A-Za-z0-9_$ -]+\.(java|kt|scala|groovy):[0-9]+|Native Method|Unknown Source)\)",
    ),
    (
        "java-stack-trace",
        r#"Exception in thread "[^"\r\n]*" [a-z]"#,
    ),
    ("python-traceback", r"Traceback \(most recent call last\):"),
    (
        "dotnet-stack-trace",
        r"at [A-Za-z_][A-Za-z0-9_.`<>]*\([^()\r\n]*\) in [^\r\n]+:line [0-9]+",
    ),
    (
        "node-stack-trace",
        r"at [^ \t\r\n()]+ \((/|[A-Za-z]:\\|file://|node:)[^()\r\n]*:[0-9]+:[0-9]+\)",
    ),
    (
        "php-error",
        r"(Fatal error|Parse error|Warning|Notice)(</b>)?: [^\r\n]* on line (<b>)?[0-9]+",
    ),
    ("ruby-stack-trace", r"\.rb:[0-9]+:in `"),
    ("sql-error", r"You have an error in your SQL syntax"),
    ("sql-error", r"SQLSTATE\[[0-9A-Z]{5}\]"),
    ("sql-error", r"ORA-[0-9]{5}:"),
    (
        "sql-error",
        r"PSQLException|PG::[A-Za-z]*Error|ERROR: +syntax error at or near",
    ),
    (
        "sql-error",
        r"(?i)unclosed quotation mark after the character string",
    ),
    (
        "sql-error",
        r"java\.sql\.SQL[A-Za-z]*Exception|SQLiteException|sqlite3\.OperationalError|SQLITE_ERROR",
    ),
    (
        "sql-error",
        r"Microsoft OLE DB Provider for (SQL Server|ODBC)|ODBC SQL Server Driver",
    ),
    ("sql-error", r"(?i)warning: (mysql|mysqli|pg|sqlite)_"),
];

/// Response headers that may name a software version.
const VERSION_HEADERS: &[&str] = &[
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
];

struct Compiled {
    jwt: Regex,
    verbose: RegexSet,
}

#[allow(clippy::expect_used)]
fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| Compiled {
        jwt: RegexBuilder::new(JWT_PATTERN)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_SIZE_LIMIT)
            .build()
            .expect("JWT pattern compiles"),
        verbose: RegexSetBuilder::new(VERBOSE_ERRORS.iter().map(|(_, p)| *p))
            .size_limit(REGEX_SIZE_LIMIT * 4)
            .dfa_size_limit(REGEX_SIZE_LIMIT * 4)
            .build()
            .expect("verbose-error patterns compile"),
    })
}

/// Gathers findings, each once.
///
/// Every candidate is kept until [`finish`](Self::finish), which sorts them
/// by severity first, so a cap never drops a more severe finding for a
/// less severe one found earlier. The candidates are bounded by the
/// checks' own caps (headers, query parameters, JWTs, cookies, one per
/// rule and place), a few thousand at most.
#[derive(Default)]
struct Collector {
    out: Vec<Finding>,
    seen: HashSet<Finding>,
}

impl Collector {
    fn add(&mut self, kind: FindingKind, side: Side, at: Where, rule: &'static str) {
        let f = Finding {
            kind,
            side,
            at,
            rule,
        };
        if self.seen.insert(f.clone()) {
            self.out.push(f);
        }
    }

    /// The most severe first (a stable sort: equal severities keep the
    /// order they were found in), at most [`MAX_PER_KIND`] per kind and
    /// [`MAX_FINDINGS_PER_FLOW`] in all.
    fn finish(mut self) -> Vec<Finding> {
        self.out.sort_by_key(|f| std::cmp::Reverse(f.severity()));
        let mut per_kind: HashMap<FindingKind, usize> = HashMap::new();
        self.out
            .into_iter()
            .filter(|f| {
                let n = per_kind.entry(f.kind).or_default();
                *n += 1;
                *n <= MAX_PER_KIND
            })
            .take(MAX_FINDINGS_PER_FLOW)
            .collect()
    }
}

/// A name for a [`Where`]: without control or invisible characters, cut
/// to [`NAME_LIMIT`] characters; `[redacted]` when the secret rules flag it.
fn plain_name(name: &str) -> String {
    let plain: String = name
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect();
    // Both forms: a secret can hide behind an invisible character.
    if crate::has_secret(name) || crate::has_secret(&plain) {
        return REDACTED.to_owned();
    }
    plain
        .chars()
        .take(NAME_LIMIT)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// `%XX` decoded (other bytes as they are; `+` is a space when `plus`),
/// then lossy UTF-8.
pub(crate) fn percent_decode(text: &str, plus: bool) -> String {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let hex = |c: &u8| char::from(*c).to_digit(16);
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'%' => {
                if let (Some(h), Some(l)) = (b.get(i + 1).and_then(hex), b.get(i + 2).and_then(hex))
                {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a readable JWT says: `(alg is none, has exp)`. `None` when the
/// token is too big, not base64url, or its header or payload isn't a JSON
/// object (with a string `alg` in the header).
fn read_jwt(token: &str) -> Option<(bool, bool)> {
    let mut parts = token.split('.');
    let (header, payload) = (parts.next()?, parts.next()?);
    let encoded = |n: usize| n.div_ceil(3) * 4;
    if header.len() > encoded(MAX_JWT_HEADER) || payload.len() > encoded(MAX_JWT_PAYLOAD) {
        return None;
    }
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let header = engine.decode(header).ok()?;
    let payload = engine.decode(payload).ok()?;
    if header.len() > MAX_JWT_HEADER || payload.len() > MAX_JWT_PAYLOAD {
        return None;
    }
    // Capped slices; serde_json stops at 128 levels of nesting with an
    // error, never a panic or a deep recursion.
    let header: serde_json::Value = serde_json::from_slice(&header).ok()?;
    let payload: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    let alg = header.as_object()?.get("alg")?.as_str()?;
    let payload = payload.as_object()?;
    Some((
        alg.eq_ignore_ascii_case("none"),
        payload.contains_key("exp"),
    ))
}

/// JWT checks on one place: `alg: none` and no `exp`.
fn jwt_checks(text: &str, side: Side, at: impl Fn() -> Where, c: &mut Collector) {
    if !text.contains("eyJ") {
        return;
    }
    let readable = compiled()
        .jwt
        .find_iter(text)
        .take(MAX_JWT_TRIES)
        .filter_map(|m| read_jwt(m.as_str()))
        .take(MAX_JWTS);
    for (alg_none, has_exp) in readable {
        if alg_none {
            c.add(FindingKind::JwtAlgNone, side, at(), "jwt-alg-none");
        }
        if !has_exp {
            c.add(FindingKind::JwtNoExpiry, side, at(), "jwt-no-exp");
        }
    }
}

/// The URL: tokens in query parameters (by name or by the secret rules),
/// secrets and JWTs in the path, query and fragment.
fn url_checks(s: &FlowSummary, c: &mut Collector) {
    let (rest, fragment) = match s.path.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (s.path.as_str(), None),
    };
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let mut plain = percent_decode(path, false);
    if let Some(f) = fragment {
        plain.push('#');
        plain.push_str(&percent_decode(f, false));
    }
    for rule in secrets::rule_ids_in(&plain) {
        if is_reported(rule) {
            c.add(FindingKind::TokenInUrl, Side::Request, Where::Url, rule);
        }
    }
    jwt_checks(&plain, Side::Request, || Where::Url, c);
    let Some(query) = query else {
        return;
    };
    for pair in query.split('&').filter(|p| !p.is_empty()).take(MAX_PARAMS) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode(name, true);
        let value = percent_decode(value, true);
        let at = || Where::Query(plain_name(&name));
        if aemu_proxy::is_token_param(&name) && !value.trim().is_empty() {
            c.add(FindingKind::TokenInUrl, Side::Request, at(), "token-param");
        } else {
            for rule in secrets::rule_ids_in(&format!("{name}={value}")) {
                if is_reported(rule) {
                    c.add(FindingKind::TokenInUrl, Side::Request, at(), rule);
                }
            }
        }
        jwt_checks(&value, Side::Request, at, c);
    }
}

fn cleartext(s: &FlowSummary, c: &mut Collector) {
    let scheme = s.scheme.as_str();
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws") {
        c.add(
            FindingKind::Cleartext,
            Side::Request,
            Where::Url,
            "cleartext-http",
        );
    }
}

/// The first header named `name` (case ignored), with its value as text.
fn header<'a>(headers: &'a [Header], name: &str) -> Option<(&'a Header, String)> {
    headers
        .iter()
        .take(MAX_HEADERS)
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| (h, String::from_utf8_lossy(&h.value).trim().to_owned()))
}

/// Secrets in headers. Credential headers (`Authorization`, `Cookie`,
/// `Set-Cookie`, …) are where credentials belong and are skipped.
fn header_secrets(headers: &[Header], side: Side, c: &mut Collector) {
    for h in headers.iter().take(MAX_HEADERS) {
        if aemu_proxy::is_credential_header(&h.name) {
            continue;
        }
        let text = format!("{}: {}", h.name, String::from_utf8_lossy(&h.value));
        for rule in secrets::rule_ids_in(&text)
            .into_iter()
            .filter(|r| is_reported(r))
        {
            c.add(
                FindingKind::Secret,
                side,
                Where::Header(plain_name(&h.name)),
                rule,
            );
        }
    }
}

fn verbose_errors(text: &str, c: &mut Collector) {
    for idx in compiled().verbose.matches(text).iter() {
        if let Some((rule, _)) = VERBOSE_ERRORS.get(idx) {
            c.add(FindingKind::VerboseError, Side::Response, Where::Body, rule);
        }
    }
}

/// Whether a header value names a version: a digit after `/` or `v`, or
/// digits around a dot.
fn names_version(value: &[u8]) -> bool {
    value
        .windows(2)
        .any(|w| matches!(w, [b'/' | b'v' | b'V', d] if d.is_ascii_digit()))
        || value
            .windows(3)
            .any(|w| matches!(w, [a, b'.', b] if a.is_ascii_digit() && b.is_ascii_digit()))
}

fn server_version(headers: &[Header], c: &mut Collector) {
    for h in headers.iter().take(MAX_HEADERS) {
        let named = VERSION_HEADERS
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&h.name));
        if named && names_version(&h.value) {
            c.add(
                FindingKind::ServerVersion,
                Side::Response,
                Where::Header(plain_name(&h.name)),
                "server-version",
            );
        }
    }
}

/// Cookie flags of every `Set-Cookie` (a deleted cookie is skipped).
fn cookies(d: &FlowDetail, c: &mut Collector) {
    let s = &d.summary;
    let tls = s.scheme.eq_ignore_ascii_case("https") || s.scheme.eq_ignore_ascii_case("wss");
    for h in d.res_headers.iter().take(MAX_HEADERS) {
        if !h.name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let text = String::from_utf8_lossy(&h.value);
        let mut parts = text.split(';');
        let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else {
            continue;
        };
        let name = name.trim();
        let value = value.trim().trim_matches('"');
        if name.is_empty() {
            continue;
        }
        let (mut secure, mut http_only, mut same_site_none) = (false, false, false);
        let mut deleted = value.is_empty();
        for attr in parts.take(MAX_ATTRS) {
            let (k, v) = attr.split_once('=').unwrap_or((attr, ""));
            let (k, v) = (k.trim(), v.trim());
            if k.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if k.eq_ignore_ascii_case("httponly") {
                http_only = true;
            } else if k.eq_ignore_ascii_case("samesite") {
                same_site_none = v.eq_ignore_ascii_case("none");
            } else if k.eq_ignore_ascii_case("max-age") {
                deleted |= v.parse::<i64>().is_ok_and(|n| n <= 0);
            }
        }
        if deleted {
            continue;
        }
        let at = || Where::Cookie(plain_name(name));
        if tls && !secure {
            c.add(
                FindingKind::CookieNoSecure,
                Side::Response,
                at(),
                "cookie-no-secure",
            );
        }
        if !http_only {
            c.add(
                FindingKind::CookieNoHttpOnly,
                Side::Response,
                at(),
                "cookie-no-httponly",
            );
        }
        if same_site_none && !secure {
            c.add(
                FindingKind::CookieSameSiteNoneInsecure,
                Side::Response,
                at(),
                "cookie-samesite-none",
            );
        }
    }
}

/// A host without its port (`[v6]` brackets dropped).
fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split_once(']').map_or(rest, |(h, _)| h);
    }
    host.split(':').next().unwrap_or(host)
}

/// The host of an origin (`scheme://host[:port]`), without the port.
fn origin_host(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, r)| r);
    strip_port(rest.split('/').next().unwrap_or(""))
}

fn cors(d: &FlowDetail, c: &mut Collector) {
    let Some((h, allow)) = header(&d.res_headers, "access-control-allow-origin") else {
        return;
    };
    let credentials = header(&d.res_headers, "access-control-allow-credentials")
        .is_some_and(|(_, v)| v.eq_ignore_ascii_case("true"));
    let at = || Where::Header(plain_name(&h.name));
    if allow == "*" {
        if credentials {
            c.add(
                FindingKind::CorsAnyWithCredentials,
                Side::Response,
                at(),
                "cors-any-credentials",
            );
        }
    } else if allow.eq_ignore_ascii_case("null") {
        let rule = if credentials {
            NULL_ORIGIN_CREDENTIALS
        } else {
            NULL_ORIGIN
        };
        c.add(FindingKind::CorsNullOrigin, Side::Response, at(), rule);
    } else if credentials {
        let reflected = header(&d.req_headers, "origin").is_some_and(|(_, origin)| {
            origin.eq_ignore_ascii_case(&allow)
                && !origin_host(&origin).eq_ignore_ascii_case(strip_port(&d.summary.host))
        });
        if reflected {
            c.add(
                FindingKind::CorsReflectedWithCredentials,
                Side::Response,
                at(),
                "cors-reflected-origin",
            );
        }
    }
}

/// An introspection query (`__schema` in the request body or URL) whose
/// answer holds the schema.
fn graphql(s: &FlowSummary, req: Option<&str>, res: Option<&str>, c: &mut Collector) {
    let Some(res) = res else {
        return;
    };
    let asked = req.is_some_and(|r| r.contains("__schema"))
        || percent_decode(&s.path, true).contains("__schema");
    if asked && res.contains("\"__schema\"") {
        c.add(
            FindingKind::GraphqlIntrospection,
            Side::Response,
            Where::Body,
            "graphql-introspection",
        );
    }
}

// ---- The findings of the store shown ----

/// Flows checked per blocking step.
const BATCH: usize = 200;
/// `Event::FindingsChanged` comes at most this often.
pub(crate) const CHANGED_EVERY: Duration = Duration::from_millis(500);
/// How often the worker looks for new or completed flows when idle.
const POLL: Duration = Duration::from_millis(250);
/// Rows per pull from the store (its own cap).
const PULL: usize = 2000;
/// How long quit waits for the worker to end.
const QUIT_WAIT: Duration = Duration::from_secs(3);

/// The findings of the store shown, as the worker last published them.
#[derive(Debug, Clone, Default)]
pub struct FindingsSnapshot {
    /// The epoch of the store checked (`CoreHandle::flows`): flow ids name
    /// other flows in another store, so these apply only while that store
    /// is shown.
    pub epoch: u64,
    /// New with each published snapshot.
    pub version: u64,
    /// The flows with at least one finding (the most severe first).
    pub by_flow: HashMap<FlowId, Vec<Finding>>,
    /// Completed flows not checked yet.
    pub pending: usize,
}

impl FindingsSnapshot {
    /// The kinds each flow has, once each, in [`FindingKind::ALL`] order
    /// (for `is:finding` and `finding:`).
    pub fn tags(&self) -> HashMap<FlowId, Vec<FindingTag>> {
        self.by_flow
            .iter()
            .map(|(id, list)| {
                let tags = FindingKind::ALL
                    .into_iter()
                    .filter(|k| list.iter().any(|f| f.kind == *k))
                    .map(|k| FindingTag(k.id()))
                    .collect();
                (*id, tags)
            })
            .collect()
    }
}

/// Says the findings changed (sends `Event::FindingsChanged`).
pub(crate) type FindingsEmit = Arc<dyn Fn() + Send + Sync>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The findings worker: one for the app, over whichever store is shown.
#[derive(Default)]
pub(crate) struct Findings {
    snap: Mutex<Arc<FindingsSnapshot>>,
    versions: AtomicU64,
    cancel: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
    running: Arc<AtomicUsize>,
    /// Quit has begun: the worker doesn't start (again).
    closed: AtomicBool,
    /// Every flow checked, in order (tests).
    #[cfg(test)]
    checked: Arc<Mutex<Vec<FlowId>>>,
}

/// Counts the worker task while it lives.
struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Findings {
    /// The findings as last published.
    pub(crate) fn snapshot(&self) -> Arc<FindingsSnapshot> {
        Arc::clone(&lock(&self.snap))
    }

    /// Starts the worker over the store `shown` (once; not after quit).
    /// Needs a tokio runtime.
    pub(crate) fn start(self: &Arc<Self>, shown: Shown, emit: FindingsEmit) {
        let mut task = lock(&self.task);
        if task.is_some() || self.closed.load(Ordering::SeqCst) {
            return;
        }
        self.running.fetch_add(1, Ordering::SeqCst);
        let running = Running(Arc::clone(&self.running));
        let job = Job {
            findings: Arc::downgrade(self),
            shown,
            cancel: self.cancel.clone(),
            emit,
            #[cfg(test)]
            log: Arc::clone(&self.checked),
        };
        *task = Some(tokio::spawn(async move {
            let _running = running;
            job.run().await;
        }));
    }

    /// Quit: the worker ends (waited for, at most [`QUIT_WAIT`]) and
    /// doesn't start again.
    pub(crate) async fn quit(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cancel.cancel();
        let task = lock(&self.task).take();
        if let Some(task) = task
            && tokio::time::timeout(QUIT_WAIT, task).await.is_err()
        {
            tracing::warn!("the findings worker took too long to end");
        }
    }

    /// Worker tasks still running (tests).
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }

    /// Every flow checked so far, in order (tests).
    #[cfg(test)]
    pub(crate) fn checked_log(&self) -> Vec<FlowId> {
        lock(&self.checked).clone()
    }

    fn publish(&self, w: &Work) {
        let version = self.versions.fetch_add(1, Ordering::SeqCst) + 1;
        *lock(&self.snap) = Arc::new(FindingsSnapshot {
            epoch: w.shown_epoch,
            version,
            by_flow: w.by_flow.clone(),
            pending: w.queue.len(),
        });
    }
}

/// The worker task.
struct Job {
    findings: Weak<Findings>,
    shown: Shown,
    cancel: CancellationToken,
    emit: FindingsEmit,
    #[cfg(test)]
    log: Arc<Mutex<Vec<FlowId>>>,
}

impl Job {
    async fn run(self) {
        let mut work: Option<Work> = None;
        let mut last_emit: Option<Instant> = None;
        let mut dirty = false;
        loop {
            if self.cancel.is_cancelled() {
                return;
            }
            let (store, shown_epoch) = {
                let shown = lock(&self.shown);
                (Arc::clone(&shown.0), shown.1)
            };
            let w = match work.take() {
                Some(w) if w.shown_epoch == shown_epoch => w,
                // The first store, or another one: everything starts over
                // (the snapshot of the old epoch is ignored meanwhile).
                _ => {
                    dirty = true;
                    self.new_work(store, shown_epoch)
                }
            };
            if !w.busy() {
                work = Some(w);
                if dirty {
                    // Events at most every CHANGED_EVERY.
                    let wait = last_emit.map_or(Duration::ZERO, |t| {
                        CHANGED_EVERY.saturating_sub(t.elapsed())
                    });
                    if !wait.is_zero() && !self.sleep(wait).await {
                        return;
                    }
                    let Some(w) = &work else { return };
                    if self.stale(w) {
                        continue;
                    }
                    if !self.publish(w) {
                        return;
                    }
                    last_emit = Some(Instant::now());
                    dirty = false;
                    continue;
                }
                if !self.sleep(POLL).await {
                    return;
                }
                continue;
            }
            let cancel = self.cancel.clone();
            let mut w = w;
            let step = tokio::task::spawn_blocking(move || {
                w.step(&cancel);
                w
            });
            let Ok(mut w) = step.await else {
                tracing::warn!("a findings step failed; findings stop until the app restarts");
                return;
            };
            if self.stale(&w) {
                // Another store is shown now: this step's ids name other
                // flows there. Dropped; the loop starts over.
                work = Some(w);
                continue;
            }
            dirty |= std::mem::take(&mut w.changed);
            if dirty && last_emit.is_none_or(|t| t.elapsed() >= CHANGED_EVERY) {
                if !self.publish(&w) {
                    return;
                }
                last_emit = Some(Instant::now());
                dirty = false;
            }
            work = Some(w);
        }
    }

    /// Sleeps `d`; `false` when cancelled meanwhile.
    async fn sleep(&self, d: Duration) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            () = tokio::time::sleep(d) => true,
        }
    }

    #[cfg(test)]
    fn new_work(&self, store: Arc<FlowStore>, shown_epoch: u64) -> Work {
        Work::new(store, shown_epoch, Arc::clone(&self.log))
    }

    #[cfg(not(test))]
    fn new_work(&self, store: Arc<FlowStore>, shown_epoch: u64) -> Work {
        Work::new(store, shown_epoch)
    }

    /// Whether another store is shown than the one `w` checked.
    fn stale(&self, w: &Work) -> bool {
        lock(&self.shown).1 != w.shown_epoch
    }

    /// Publishes `w`'s findings and says so; `false` when the worker is to
    /// end (quit, or the core is gone).
    fn publish(&self, w: &Work) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let Some(findings) = self.findings.upgrade() else {
            return false;
        };
        findings.publish(w);
        (self.emit)();
        true
    }
}

/// The checks of one store; moved into each blocking step.
struct Work {
    store: Arc<FlowStore>,
    /// The epoch of the store shown (`CoreHandle::flows`).
    shown_epoch: u64,
    /// The store's own epoch (new when it is cleared).
    flow_epoch: Option<u64>,
    next_seq: u64,
    /// `FlowStore::version` at the last pull.
    seen_version: Option<(u64, u64)>,
    /// Completed flows taken in (checked or queued).
    seen: HashSet<FlowId>,
    /// Flows to check, oldest first (taken from the end).
    queue: Vec<FlowId>,
    by_flow: HashMap<FlowId, Vec<Finding>>,
    /// The store's oldest flow at the last pull.
    oldest: FlowId,
    /// Something to publish since the last step.
    changed: bool,
    #[cfg(test)]
    log: Arc<Mutex<Vec<FlowId>>>,
}

impl Work {
    fn new(
        store: Arc<FlowStore>,
        shown_epoch: u64,
        #[cfg(test)] log: Arc<Mutex<Vec<FlowId>>>,
    ) -> Work {
        Work {
            store,
            shown_epoch,
            flow_epoch: None,
            next_seq: 0,
            seen_version: None,
            seen: HashSet::new(),
            queue: Vec::new(),
            by_flow: HashMap::new(),
            oldest: FlowId(0),
            changed: true,
            #[cfg(test)]
            log,
        }
    }

    /// Whether there is anything to do: flows queued, or the store changed.
    fn busy(&self) -> bool {
        !self.queue.is_empty() || self.seen_version != Some(self.store.version())
    }

    /// Takes in the flows that completed since the last pull; a cleared
    /// store starts over, and flows the store dropped are forgotten.
    /// Blocking.
    fn pull(&mut self) {
        let version = self.store.version();
        if self.seen_version == Some(version) {
            return;
        }
        let mut added = false;
        loop {
            let mut pull = self.store.summaries_since(self.next_seq, PULL);
            if self.flow_epoch != Some(pull.epoch) {
                if self.flow_epoch.is_some() {
                    self.next_seq = 0;
                    self.seen.clear();
                    self.queue.clear();
                    self.by_flow.clear();
                    self.oldest = FlowId(0);
                    self.changed = true;
                    pull = self.store.summaries_since(0, PULL);
                }
                self.flow_epoch = Some(pull.epoch);
            }
            let full = pull.rows.len() >= PULL;
            for row in pull.rows {
                if row.state != FlowState::Pending && self.seen.insert(row.id) {
                    self.queue.push(row.id);
                    added = true;
                }
            }
            self.next_seq = self.next_seq.max(pull.next_seq);
            // Flows the store dropped (its caps) are forgotten.
            let oldest = pull.oldest_id;
            if oldest > self.oldest {
                self.oldest = oldest;
                let before = self.by_flow.len();
                self.by_flow.retain(|id, _| *id >= oldest);
                self.seen.retain(|id| *id >= oldest);
                self.changed |= self.by_flow.len() != before;
            }
            if !full {
                break;
            }
        }
        if added {
            self.queue.sort_unstable();
            self.changed = true;
        }
        self.seen_version = Some(version);
    }

    /// Pulls, then checks up to [`BATCH`] flows, newest first. Blocking.
    fn step(&mut self, cancel: &CancellationToken) {
        self.pull();
        if self.queue.is_empty() {
            return;
        }
        // Bytes still queued for the spill writer must be on disk first.
        self.store.sync();
        for _ in 0..BATCH {
            if cancel.is_cancelled() {
                return;
            }
            let Some(id) = self.queue.pop() else {
                break;
            };
            self.check(id);
            self.changed = true;
        }
    }

    /// Checks flow `id` (once).
    fn check(&mut self, id: FlowId) {
        #[cfg(test)]
        lock(&self.log).push(id);
        let Some(d) = self.store.detail(id) else {
            // Dropped from the store meanwhile.
            return;
        };
        let req = body_with_info(&self.store, id, Side::Request, &d.req_body);
        let res = body_with_info(&self.store, id, Side::Response, &d.res_body);
        let found = check_flow(&d, &req, &res);
        if !found.is_empty() {
            self.by_flow.insert(id, found);
        }
    }
}

/// Flows listed per kind and app in the report; the rest are counted.
pub const REPORT_GROUP_FLOWS: usize = 50;
/// Apps named per kind in the report's summary.
const REPORT_SUMMARY_APPS: usize = 5;
/// URLs in the report are cut to this many characters.
const REPORT_URL_CHARS: usize = 300;

/// What the report's URLs mask: what the secret rules flag, and token
/// parameter names (their values go with them).
fn report_secret(text: &str) -> bool {
    secrets::has_secret(text) || aemu_proxy::is_token_param(text)
}

/// `text` as a Markdown code span: control characters dropped, backticks
/// made quotes, `|` escaped (for table cells), at most `max` characters.
pub(crate) fn md_code(text: &str, max: usize) -> String {
    let mut out = String::from("`");
    for c in text.chars().filter(|c| !c.is_control()).take(max) {
        match c {
            '`' => out.push('\''),
            '|' => out.push_str("\\|"),
            c => out.push(c),
        }
    }
    out.push('`');
    out
}

/// Where a finding is, in words; names as code, never a value.
fn where_words(f: &Finding) -> String {
    let side = match f.side {
        Side::Request => "request",
        Side::Response => "response",
    };
    match &f.at {
        Where::Url => "URL".to_owned(),
        Where::Query(n) => format!("query parameter {}", md_code(n, NAME_LIMIT)),
        Where::Header(n) => format!("{side} header {}", md_code(n, NAME_LIMIT)),
        Where::Cookie(n) => format!("{side} cookie {}", md_code(n, NAME_LIMIT)),
        Where::Body => format!("{side} body"),
    }
}

/// `lo` alone, or "`lo` to `hi`".
fn severity_words(lo: Severity, hi: Severity) -> String {
    if lo == hi {
        hi.label().to_owned()
    } else {
        format!("{} to {}", lo.label(), hi.label())
    }
}

fn flows_word(n: usize) -> String {
    format!("{n} {}", if n == 1 { "flow" } else { "flows" })
}

/// One kind's flows: by app (package label), each flow with its findings
/// of that kind.
type KindGroup<'a> = BTreeMap<String, Vec<(&'a FlowSummary, Vec<&'a Finding>)>>;

/// The findings of `snap` on the flows `rows` (of `device`, or every
/// device), as Markdown: a title, the date, the scope, a summary table
/// (kind · severity · flows · apps), then per kind and app the flows as
/// `METHOD` and URL (masked as in a HAR export without credentials),
/// status and where, [`REPORT_GROUP_FLOWS`] per group, then "and N more".
/// Names only, never a value.
pub fn findings_report(
    snap: &FindingsSnapshot,
    rows: &[FlowSummary],
    device: Option<&str>,
    app_version: &str,
) -> String {
    let rows: Vec<&FlowSummary> = rows
        .iter()
        .filter(|r| device.is_none_or(|d| r.device == d))
        .collect();
    let mut groups: BTreeMap<FindingKind, KindGroup<'_>> = BTreeMap::new();
    let mut with_findings = 0;
    for r in &rows {
        let Some(list) = snap.by_flow.get(&r.id).filter(|l| !l.is_empty()) else {
            continue;
        };
        with_findings += 1;
        for kind in FindingKind::ALL {
            let of_kind: Vec<&Finding> = list.iter().filter(|f| f.kind == kind).collect();
            if !of_kind.is_empty() {
                groups
                    .entry(kind)
                    .or_default()
                    .entry(r.package_label().to_owned())
                    .or_default()
                    .push((r, of_kind));
            }
        }
    }
    let now = time::OffsetDateTime::now_utc();
    let mut md = String::from("# Findings report\n\n");
    md.push_str(&format!(
        "- Saved: {:04}-{:02}-{:02} {:02}:{:02} UTC\n",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute()
    ));
    md.push_str(&format!(
        "- App: AndroidEmulator {}\n",
        md_code(app_version, 32)
    ));
    let scope = match device {
        Some(d) => format!("device {}", md_code(d, 128)),
        None => "every device".to_owned(),
    };
    md.push_str(&format!(
        "- Scope: {scope} · {} · {} with findings\n",
        flows_word(rows.len()),
        with_findings
    ));
    if snap.pending > 0 {
        md.push_str(&format!(
            "- Still being checked when saved: {} (not in this report)\n",
            flows_word(snap.pending)
        ));
    }
    md.push_str(
        "\nPassive checks of the recorded traffic: nothing was sent or changed. Each finding \
         names where it is, never a value; URLs are masked as in a HAR export without \
         credentials.\n\n## Summary\n\n",
    );
    if groups.is_empty() {
        md.push_str("No findings.\n");
        return md;
    }
    // The most severe kinds first, then in the usual order.
    let mut kinds: Vec<(FindingKind, Severity, Severity)> = groups
        .iter()
        .map(|(kind, apps)| {
            let all = apps
                .values()
                .flatten()
                .flat_map(|(_, f)| f.iter().map(|f| f.severity()));
            let (lo, hi) = all.fold((Severity::High, Severity::Info), |(lo, hi), s| {
                (lo.min(s), hi.max(s))
            });
            (*kind, lo, hi)
        })
        .collect();
    kinds.sort_by_key(|(kind, _, hi)| (std::cmp::Reverse(*hi), *kind));
    md.push_str("| Finding | Severity | Flows | Apps |\n| --- | --- | ---: | --- |\n");
    for (kind, lo, hi) in &kinds {
        let Some(apps) = groups.get(kind) else {
            continue;
        };
        let count: usize = apps.values().map(Vec::len).sum();
        let mut names: Vec<String> = apps
            .keys()
            .take(REPORT_SUMMARY_APPS)
            .map(|a| md_code(a, 128))
            .collect();
        if apps.len() > REPORT_SUMMARY_APPS {
            names.push(format!("and {} more", apps.len() - REPORT_SUMMARY_APPS));
        }
        md.push_str(&format!(
            "| {} | {} | {count} | {} |\n",
            kind.title(),
            severity_words(*lo, *hi),
            names.join(", ")
        ));
    }
    for (kind, lo, hi) in &kinds {
        let Some(apps) = groups.get(kind) else {
            continue;
        };
        md.push_str(&format!(
            "\n## {}\n\nSeverity: {}. {}\n",
            kind.title(),
            severity_words(*lo, *hi),
            kind.advice()
        ));
        for (app, flows) in apps {
            md.push_str(&format!(
                "\n### {} ({})\n\n",
                md_code(app, 128),
                flows_word(flows.len())
            ));
            for (s, found) in flows.iter().take(REPORT_GROUP_FLOWS) {
                let url = crate::redacted_url(s, &report_secret);
                let status = s
                    .status
                    .map_or_else(|| "no response".to_owned(), |c| c.to_string());
                let mut wheres: Vec<String> = Vec::new();
                for f in found {
                    let w = where_words(f);
                    if !wheres.contains(&w) {
                        wheres.push(w);
                    }
                }
                let severity = found
                    .iter()
                    .map(|f| f.severity())
                    .max()
                    .unwrap_or(kind.severity());
                md.push_str(&format!(
                    "- {} {} · {status} · {} · {}\n",
                    md_code(&s.method, 16),
                    md_code(&url, REPORT_URL_CHARS),
                    wheres.join(", "),
                    severity.label()
                ));
            }
            if flows.len() > REPORT_GROUP_FLOWS {
                md.push_str(&format!(
                    "- and {} more\n",
                    flows.len() - REPORT_GROUP_FLOWS
                ));
            }
        }
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{
        BodyInfo, EditMark, FlowId, FlowState, FlowSummary, Header, Origin, Protocol, Transport,
    };
    use std::time::{Duration, Instant};

    fn hs(list: &[(&str, &str)]) -> Vec<Header> {
        list.iter()
            .map(|(n, v)| Header {
                name: (*n).into(),
                value: v.as_bytes().to_vec(),
            })
            .collect()
    }

    fn flow(scheme: &str, path: &str, req: &[(&str, &str)], res: &[(&str, &str)]) -> FlowDetail {
        FlowDetail {
            summary: FlowSummary {
                id: FlowId(1),
                seq: 1,
                conn: 1,
                started: time::OffsetDateTime::UNIX_EPOCH,
                device: "Phone".into(),
                package: None,
                method: "POST".into(),
                scheme: scheme.into(),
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

    fn body(t: &str) -> AnalysisBody {
        if t.is_empty() {
            AnalysisBody::Empty
        } else {
            AnalysisBody::Text(t.to_owned())
        }
    }

    fn check(d: &FlowDetail, req: &str, res: &str) -> Vec<Finding> {
        check_flow(d, &body(req), &body(res))
    }

    fn https(req: &[(&str, &str)], res: &[(&str, &str)]) -> FlowDetail {
        flow("https", "/v1/items", req, res)
    }

    fn kinds(v: &[Finding]) -> Vec<FindingKind> {
        v.iter().map(|f| f.kind).collect()
    }

    fn has(v: &[Finding], kind: FindingKind, side: Side, at: Where) -> bool {
        v.iter()
            .any(|f| f.kind == kind && f.side == side && f.at == at)
    }

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
    }

    fn jwt(header: &str, payload: &str) -> String {
        format!("{}.{}.c2lnbmF0dXJl", b64(header), b64(payload))
    }

    #[test]
    fn secret_in_a_response_body_is_a_finding_without_text() {
        // Beyond the first 4 KiB, so the whole body is scanned.
        let res = format!("{}{{\"k\":\"AKIAQWERTYUIOPASDFGH\"}}", "x ".repeat(5000)); // secret-scan:allow
        let d = https(&[], &[("Content-Type", "application/json")]);
        let f = check(&d, "", &res);
        assert!(
            f.iter().any(|f| f.kind == FindingKind::Secret
                && f.side == Side::Response
                && f.at == Where::Body
                && f.rule == "aws-key"),
            "{f:?}"
        );
        let dbg = format!("{f:?}");
        assert!(!dbg.contains("AKIA") && !dbg.contains("QWERTY"), "{dbg}");
    }

    fn secret(f: &[Finding], side: Side, at: Where, rule: &str) -> Option<Severity> {
        f.iter()
            .find(|f| {
                f.kind == FindingKind::Secret && f.side == side && f.at == at && f.rule == rule
            })
            .map(Finding::severity)
    }

    #[test]
    fn login_body_password_is_info() {
        let req = r#"{"username":"jane","password":"hunter2hunter2"}"#; // secret-scan:allow
        let res = r#"{"access_token":"abcdef0123456789abcdef"}"#; // secret-scan:allow
        let f = check(&https(&[], &[]), req, res);
        assert_eq!(
            secret(&f, Side::Request, Where::Body, "password"),
            Some(Severity::Info),
            "{f:?}"
        );
        assert_eq!(
            secret(&f, Side::Response, Where::Body, "password"),
            Some(Severity::Info),
            "{f:?}"
        );
        assert!(f.iter().all(|f| f.severity() == Severity::Info), "{f:?}");
    }

    #[test]
    fn email_in_a_response_is_not_a_finding() {
        let res = r#"{"contacts":["jane.doe@example.com","joe@example.org"]}"#;
        let d = flow("https", "/v1/users?email=jane.doe%40example.com", &[], &[]);
        assert!(check(&d, "", res).is_empty());
        let d = https(&[], &[("X-Contact", "jane.doe@example.com")]);
        assert!(check(&d, "", "").is_empty());
    }

    #[test]
    fn aws_key_in_a_response_is_high() {
        let res = format!(
            "{} {{\"k\":\"AKIAQWERTYUIOPASDFGH\"}}", // secret-scan:allow
            "jane.doe@example.com ".repeat(40)
        );
        let f = check(&https(&[], &[]), "", &res);
        assert_eq!(
            secret(&f, Side::Response, Where::Body, "aws-key"),
            Some(Severity::High),
            "{f:?}"
        );
        assert_eq!(f[0].severity(), Severity::High);
        assert_eq!(FindingKind::Secret.severity(), Severity::High);
    }

    #[test]
    fn high_key_survives_many_info_secrets() {
        // Info secrets in request headers are gathered before the High key
        // in the response body; the key must still be kept.
        let names: Vec<String> = (0..12).map(|i| format!("X-P{i}")).collect();
        let req: Vec<(&str, &str)> = names
            .iter()
            .map(|n| (n.as_str(), "password=hunter2hunter2")) // secret-scan:allow
            .collect();
        let res = r#"{"k":"AKIAQWERTYUIOPASDFGH"}"#; // secret-scan:allow
        let f = check(&https(&req, &[]), "", res);
        assert_eq!(
            secret(&f, Side::Response, Where::Body, "aws-key"),
            Some(Severity::High),
            "{f:?}"
        );
        assert_eq!(f[0].severity(), Severity::High);
        let secrets = f.iter().filter(|x| x.kind == FindingKind::Secret).count();
        assert_eq!(secrets, MAX_PER_KIND, "{f:?}");
        // Equal severities keep the order they were found in.
        let info: Vec<&Where> = f
            .iter()
            .filter(|x| x.kind == FindingKind::Secret && x.severity() == Severity::Info)
            .map(|x| &x.at)
            .collect();
        let expected: Vec<Where> = (0..MAX_PER_KIND - 1)
            .map(|i| Where::Header(format!("X-P{i}")))
            .collect();
        assert_eq!(info, expected.iter().collect::<Vec<_>>());
    }

    #[test]
    fn secrets_in_headers_skip_credential_headers() {
        let d = https(
            &[
                ("Authorization", "Bearer abcdef0123456789abcdef"), // secret-scan:allow
                ("Cookie", "api_key=abcdef0123456789"),             // secret-scan:allow
                ("X-Api-Key", "AKIAQWERTYUIOPASDFGH"),              // secret-scan:allow
            ],
            &[],
        );
        let f = check(&d, "", "");
        assert_eq!(
            secret(
                &f,
                Side::Request,
                Where::Header("X-Api-Key".into()),
                "aws-key"
            ),
            Some(Severity::High),
            "{f:?}"
        );
        assert!(
            !f.iter().any(
                |f| matches!(&f.at, Where::Header(n) if n == "Authorization" || n == "Cookie")
            ),
            "{f:?}"
        );
    }

    #[test]
    fn secret_rule_hit_on_an_unlisted_query_name_is_token_in_url() {
        let d = flow("https", "/v1/items?k=AKIAQWERTYUIOPASDFGH", &[], &[]); // secret-scan:allow
        let f = check(&d, "", "");
        assert!(
            f.iter().any(|f| f.kind == FindingKind::TokenInUrl
                && f.at == Where::Query("k".into())
                && f.rule == "aws-key"),
            "{f:?}"
        );
    }

    #[test]
    fn cleartext_http_is_a_finding() {
        let d = flow("http", "/v1/items", &[], &[]);
        let f = check(&d, "", "");
        assert!(
            has(&f, FindingKind::Cleartext, Side::Request, Where::Url),
            "{f:?}"
        );
        let f = check(&https(&[], &[]), "", "");
        assert!(!kinds(&f).contains(&FindingKind::Cleartext));
    }

    #[test]
    fn access_token_in_query_is_token_in_url() {
        let d = flow("https", "/cb?page=2&access_token=zq9xv7&x=1", &[], &[]);
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::TokenInUrl,
                Side::Request,
                Where::Query("access_token".into())
            ),
            "{f:?}"
        );
        assert!(!format!("{f:?}").contains("zq9xv7"));
        // An empty value is no token.
        let d = flow("https", "/cb?access_token=&page=2", &[], &[]);
        assert!(!kinds(&check(&d, "", "")).contains(&FindingKind::TokenInUrl));
    }

    #[test]
    fn jwt_alg_none_is_high() {
        let t = jwt(r#"{"alg":"none"}"#, r#"{"sub":"1","exp":1900000000}"#);
        let auth = format!("Bearer {t}");
        let d = https(&[("Authorization", auth.as_str())], &[]);
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::JwtAlgNone,
                Side::Request,
                Where::Header("Authorization".into())
            ),
            "{f:?}"
        );
        assert!(!kinds(&f).contains(&FindingKind::JwtNoExpiry));
        assert_eq!(FindingKind::JwtAlgNone.severity(), Severity::High);
        assert!(!format!("{f:?}").contains(&t[..10]));
        // A signed token is fine.
        let t = jwt(r#"{"alg":"HS256"}"#, r#"{"sub":"1","exp":1900000000}"#);
        let auth = format!("Bearer {t}");
        let d = https(&[("Authorization", auth.as_str())], &[]);
        let f = check(&d, "", "");
        assert!(!kinds(&f).contains(&FindingKind::JwtAlgNone), "{f:?}");
    }

    #[test]
    fn jwt_without_exp_is_info() {
        let t = jwt(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"1"}"#);
        let res = format!(r#"{{"token":"{t}"}}"#);
        let f = check(&https(&[], &[]), "", &res);
        assert!(
            has(&f, FindingKind::JwtNoExpiry, Side::Response, Where::Body),
            "{f:?}"
        );
        assert_eq!(FindingKind::JwtNoExpiry.severity(), Severity::Info);
        let t = jwt(r#"{"alg":"HS256"}"#, r#"{"sub":"1","exp":1900000000}"#);
        let res = format!(r#"{{"token":"{t}"}}"#);
        let f = check(&https(&[], &[]), "", &res);
        assert!(!kinds(&f).contains(&FindingKind::JwtNoExpiry), "{f:?}");
    }

    #[test]
    fn malformed_jwt_is_ignored() {
        let none = b64(r#"{"alg":"none"}"#);
        let bodies = [
            // Not base64 at all (length 1 mod 4), and not JSON.
            "eyJAAAAAA.eyJBBBBBB.x".to_string(),
            "eyJhbGciOi.eyJzdWIi.x".to_string(),
            // A 1 MiB header part, and a 1 MiB payload.
            format!("eyJ{}.{}.x", "A".repeat(1 << 20), b64(r#"{"sub":"1"}"#)),
            format!("{none}.eyJ{}.x", "A".repeat(1 << 20)),
            // JSON nested 10 000 deep, in the header and in the payload.
            format!("{}.{}.x", b64(&"[".repeat(10_000)), b64(r#"{"sub":"1"}"#)),
            format!("{none}.{}.x", b64(&"[".repeat(10_000))),
            format!("{}.{}.x", b64(&"{\"a\":".repeat(600)), b64("{}")),
            // JSON, but not objects.
            format!("{}.{}.x", b64("\"none\""), b64("[1]")),
        ];
        for b in &bodies {
            let auth = format!("Bearer {b}");
            let d = https(&[("Authorization", auth.as_str())], &[]);
            let f = check(&d, b, b);
            assert!(
                !kinds(&f)
                    .iter()
                    .any(|k| matches!(k, FindingKind::JwtAlgNone | FindingKind::JwtNoExpiry)),
                "{f:?}"
            );
        }
    }

    #[test]
    fn java_stack_trace_is_a_verbose_error() {
        let res = "java.lang.NullPointerException: user\n\tat com.example.api.UserController.get(UserController.java:42)\n\tat java.base/java.lang.Thread.run(Thread.java:833)\n";
        let f = check(&https(&[], &[]), "", res);
        assert!(
            f.iter().any(|f| f.kind == FindingKind::VerboseError
                && f.side == Side::Response
                && f.at == Where::Body
                && f.rule == "java-stack-trace"),
            "{f:?}"
        );
        let f = check(
            &https(&[], &[]),
            "",
            "Traceback (most recent call last):\n  File \"app.py\", line 3",
        );
        assert!(f.iter().any(|f| f.rule == "python-traceback"), "{f:?}");
    }

    #[test]
    fn sql_error_is_a_verbose_error() {
        for res in [
            "You have an error in your SQL syntax; check the manual near ''' at line 1",
            "SQLSTATE[42000]: Syntax error or access violation",
            "ORA-00933: SQL command not properly ended",
            "org.postgresql.util.PSQLException: ERROR: syntax error at or near \"'\"",
        ] {
            let f = check(&https(&[], &[]), "", res);
            assert!(
                f.iter()
                    .any(|f| f.kind == FindingKind::VerboseError && f.rule == "sql-error"),
                "{res}: {f:?}"
            );
        }
        // Not in the request: the app may send any text.
        let f = check(&https(&[], &[]), "You have an error in your SQL syntax", "");
        assert!(!kinds(&f).contains(&FindingKind::VerboseError));
    }

    #[test]
    fn server_header_with_version_is_info() {
        let d = https(
            &[],
            &[("Server", "nginx/1.25.3"), ("X-Powered-By", "PHP/8.1.2")],
        );
        let f = check(&d, "", "");
        assert!(has(
            &f,
            FindingKind::ServerVersion,
            Side::Response,
            Where::Header("Server".into())
        ));
        assert!(has(
            &f,
            FindingKind::ServerVersion,
            Side::Response,
            Where::Header("X-Powered-By".into())
        ));
        assert_eq!(FindingKind::ServerVersion.severity(), Severity::Info);
        let d = https(&[], &[("Server", "nginx"), ("X-Powered-By", "Express")]);
        assert!(check(&d, "", "").is_empty());
    }

    #[test]
    fn cookie_without_secure_on_https() {
        let d = https(
            &[],
            &[("Set-Cookie", "sid=q7v9z2; Path=/; HttpOnly; SameSite=Lax")],
        );
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::CookieNoSecure,
                Side::Response,
                Where::Cookie("sid".into())
            ),
            "{f:?}"
        );
        assert!(!format!("{f:?}").contains("q7v9z2"));
        // Over plain HTTP the cookie can't be Secure; Cleartext says it.
        let d = flow(
            "http",
            "/",
            &[],
            &[("Set-Cookie", "sid=q7v9z2; HttpOnly; SameSite=Lax")],
        );
        assert!(!kinds(&check(&d, "", "")).contains(&FindingKind::CookieNoSecure));
        // A deleted cookie is no finding.
        let d = https(&[], &[("Set-Cookie", "sid=; Max-Age=0")]);
        assert!(check(&d, "", "").is_empty());
    }

    #[test]
    fn cookie_without_httponly() {
        let d = https(&[], &[("set-cookie", "sid=x1; Secure; SameSite=Strict")]);
        let f = check(&d, "", "");
        assert!(has(
            &f,
            FindingKind::CookieNoHttpOnly,
            Side::Response,
            Where::Cookie("sid".into())
        ));
        let d = https(&[], &[("set-cookie", "sid=x1; secure; httponly")]);
        assert!(check(&d, "", "").is_empty());
    }

    #[test]
    fn samesite_none_without_secure() {
        let d = https(&[], &[("Set-Cookie", "sid=x1; HttpOnly; SameSite=None")]);
        let f = check(&d, "", "");
        assert!(has(
            &f,
            FindingKind::CookieSameSiteNoneInsecure,
            Side::Response,
            Where::Cookie("sid".into())
        ));
        let d = https(
            &[],
            &[("Set-Cookie", "sid=x1; HttpOnly; Secure; SameSite=None")],
        );
        assert!(check(&d, "", "").is_empty());
    }

    #[test]
    fn cors_star_with_credentials() {
        let acao = "Access-Control-Allow-Origin";
        let d = https(
            &[],
            &[(acao, "*"), ("Access-Control-Allow-Credentials", "true")],
        );
        let f = check(&d, "", "");
        assert!(has(
            &f,
            FindingKind::CorsAnyWithCredentials,
            Side::Response,
            Where::Header(acao.into())
        ));
        assert_eq!(
            FindingKind::CorsAnyWithCredentials.severity(),
            Severity::Info
        );
        assert_eq!(
            FindingKind::CorsAnyWithCredentials.advice(),
            "Browsers refuse this combination; the server is misconfigured."
        );
        let d = https(&[], &[(acao, "*")]);
        assert!(check(&d, "", "").is_empty());
    }

    #[test]
    fn cors_reflected_origin_with_credentials() {
        let acao = "Access-Control-Allow-Origin";
        let d = https(
            &[("Origin", "https://evil.example")],
            &[
                (acao, "https://evil.example"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
        );
        let f = check(&d, "", "");
        assert!(has(
            &f,
            FindingKind::CorsReflectedWithCredentials,
            Side::Response,
            Where::Header(acao.into())
        ));
        assert_eq!(
            FindingKind::CorsReflectedWithCredentials.severity(),
            Severity::High
        );
        // The flow's own origin isn't cross-origin.
        let d = https(
            &[("Origin", "https://api.example.com")],
            &[
                (acao, "https://api.example.com"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
        );
        assert!(check(&d, "", "").is_empty());
        // Without credentials it's no finding.
        let d = https(
            &[("Origin", "https://evil.example")],
            &[(acao, "https://evil.example")],
        );
        assert!(check(&d, "", "").is_empty());
    }

    #[test]
    fn cors_null_origin() {
        let acao = "Access-Control-Allow-Origin";
        let d = https(&[("Origin", "null")], &[(acao, "null")]);
        let f = check(&d, "", "");
        assert!(has(
            &f,
            FindingKind::CorsNullOrigin,
            Side::Response,
            Where::Header(acao.into())
        ));
        assert_eq!(f[0].severity(), Severity::Low);
        let d = https(
            &[("Origin", "null")],
            &[(acao, "null"), ("Access-Control-Allow-Credentials", "true")],
        );
        let f = check(&d, "", "");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::CorsNullOrigin);
        assert_eq!(f[0].severity(), Severity::Medium);
        assert!(!kinds(&f).contains(&FindingKind::CorsReflectedWithCredentials));
    }

    #[test]
    fn graphql_introspection_answered() {
        let req = r#"{"query":"query IntrospectionQuery { __schema { queryType { name } types { name } } }"}"#;
        let res = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[]}}}"#;
        let d = flow("https", "/graphql", &[], &[]);
        let f = check(&d, req, res);
        assert!(
            has(
                &f,
                FindingKind::GraphqlIntrospection,
                Side::Response,
                Where::Body
            ),
            "{f:?}"
        );
        // Refused: no schema in the answer.
        let res = r#"{"errors":[{"message":"introspection is disabled"}]}"#;
        assert!(check(&d, req, res).is_empty());
        // A query sent in the URL counts too.
        let d = flow(
            "https",
            "/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D",
            &[],
            &[],
        );
        let res = r#"{"data":{"__schema":{"types":[]}}}"#;
        assert!(kinds(&check(&d, "", res)).contains(&FindingKind::GraphqlIntrospection));
    }

    #[test]
    fn no_more_than_32_findings_per_flow() {
        let cookies: Vec<String> = (0..60).map(|i| format!("c{i}=v; SameSite=None")).collect();
        let keys: Vec<String> = (0..20).map(|i| format!("X-K{i}")).collect();
        let t = jwt(r#"{"alg":"none"}"#, r#"{"sub":"1","exp":1}"#);
        let auth = format!("Bearer {t}");
        let mut res: Vec<(&str, &str)> =
            cookies.iter().map(|c| ("Set-Cookie", c.as_str())).collect();
        res.push(("Server", "Apache/2.4.1"));
        let mut req: Vec<(&str, &str)> = keys
            .iter()
            .map(|k| (k.as_str(), "AKIAQWERTYUIOPASDFGH")) // secret-scan:allow
            .collect();
        req.push(("Authorization", auth.as_str()));
        let query: Vec<String> = (0..20)
            .map(|i| format!("sid{i}=AKIAQWERTYUIOPASDFGH")) // secret-scan:allow
            .collect();
        let path = format!("/v1?{}", query.join("&"));
        let d = flow("https", &path, &req, &res);
        let f = check(&d, "", "");
        assert_eq!(f.len(), MAX_FINDINGS_PER_FLOW);
        // The most severe come first and are kept.
        assert_eq!(f[0].kind, FindingKind::JwtAlgNone);
        assert!(f.windows(2).all(|w| w[0].severity() >= w[1].severity()));
        // No kind crowds the others out.
        for k in kinds(&f) {
            assert!(kinds(&f).iter().filter(|x| **x == k).count() <= MAX_PER_KIND);
        }
        let d = https(&[], &res);
        assert!(kinds(&check(&d, "", "")).contains(&FindingKind::ServerVersion));
    }

    #[test]
    fn clean_flow_has_none() {
        let d = https(
            &[
                ("Content-Type", "application/json"),
                ("Origin", "https://api.example.com"),
                ("Accept", "*/*"),
            ],
            &[
                ("Content-Type", "application/json"),
                ("Server", "nginx"),
                (
                    "Set-Cookie",
                    "sid=x1; Path=/; Secure; HttpOnly; SameSite=Lax",
                ),
                ("Access-Control-Allow-Origin", "https://app.example.com"),
                ("Cache-Control", "no-store"),
            ],
        );
        let f = check(&d, r#"{"page":2}"#, r#"{"items":[1,2,3],"next":null}"#);
        assert!(f.is_empty(), "{f:?}");
        assert!(
            check_flow(
                &d,
                &AnalysisBody::Unsearchable("x"),
                &AnalysisBody::Bytes(vec![0, 159, 146, 150])
            )
            .is_empty()
        );
    }

    #[test]
    fn names_are_cut_and_made_plain() {
        let long = format!("t\u{202e}\u{7}{}", "n".repeat(200));
        let cookie = format!("{long}=v; Secure");
        let d = flow(
            "https",
            "/a?page=1&api_key=zz",
            &[],
            &[("Set-Cookie", cookie.as_str())],
        );
        let f = check(&d, "", "");
        let names: Vec<&String> = f
            .iter()
            .filter_map(|x| match &x.at {
                Where::Query(n) | Where::Cookie(n) | Where::Header(n) => Some(n),
                _ => None,
            })
            .collect();
        assert!(names.iter().any(|n| n.starts_with("tn")), "{f:?}");
        for n in names {
            assert!(n.chars().count() <= 64, "{n}");
            assert!(!n.chars().any(|c| c.is_control() || c == '\u{202e}'), "{n}");
        }
        assert!(
            has(
                &f,
                FindingKind::TokenInUrl,
                Side::Request,
                Where::Query("api_key".into())
            ),
            "{f:?}"
        );
        // A name the secret rules flag is never shown.
        let d = https(&[], &[("Set-Cookie", "AKIAQWERTYUIOPASDFGH=1; Secure")]); // secret-scan:allow
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::CookieNoHttpOnly,
                Side::Response,
                Where::Cookie("[redacted]".into())
            ),
            "{f:?}"
        );
    }

    #[test]
    fn redacted_url_masks_token_params() {
        let d = flow("https", "/cb?access_token=zq9xv7abc&page=1", &[], &[]); // secret-scan:allow
        assert_eq!(
            crate::redacted_url(&d.summary, &crate::has_secret),
            "https://api.example.com/cb?access_token=[redacted]&page=1"
        );
        let d = flow("https", "/v1/items?page=1", &[], &[]);
        assert_eq!(
            crate::redacted_url(&d.summary, &crate::has_secret),
            "https://api.example.com/v1/items?page=1"
        );
    }

    #[test]
    fn checks_are_linear_on_1_mib_bodies() {
        const MIB: usize = 1 << 20;
        let fill = |unit: &str| unit.repeat(MIB / unit.len());
        let bodies = [
            fill("eyJ"),
            fill("eyJAAAAA."),
            fill("a@a"),
            fill("password="),
            fill("\tat a.b("),
            fill("__schema "),
            fill("x"),
        ];
        let d = https(
            &[("Origin", "https://evil.example")],
            &[
                ("Access-Control-Allow-Origin", "https://evil.example"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
        );
        let _ = check(&d, "warm", "up");
        for b in &bodies {
            let t0 = Instant::now();
            let _ = check(&d, b, b);
            let took = t0.elapsed();
            assert!(
                took < Duration::from_millis(100),
                "{took:?} for {:?}",
                &b[..12]
            );
        }
    }

    // ---- Task 15: the worker, the filter keys and the report ----

    use crate::analysis::testing::{add_flow, finish, header};
    use crate::flowquery::{FindingTag, FlowFacts, FlowQuery};
    use crate::proxy::Shown;
    use aemu_proxy::{FlowStore, StoreLimits};
    use std::sync::{Arc, Mutex};

    struct Rig {
        _dir: tempfile::TempDir,
        store: Arc<FlowStore>,
        shown: Shown,
        findings: Arc<Findings>,
        emitted: Arc<Mutex<Vec<Instant>>>,
    }

    impl Rig {
        fn new() -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(FlowStore::new(
                dir.path().join("flows"),
                StoreLimits::default(),
            ));
            let shown: Shown = Arc::new(Mutex::new((Arc::clone(&store), 1)));
            Rig {
                _dir: dir,
                store,
                shown,
                findings: Arc::new(Findings::default()),
                emitted: Arc::default(),
            }
        }

        fn start(&self) {
            let log = Arc::clone(&self.emitted);
            let emit: FindingsEmit = Arc::new(move || log.lock().unwrap().push(Instant::now()));
            self.findings.start(Arc::clone(&self.shown), emit);
        }

        /// Waits (at most 30 s) until the snapshot passes `ok`.
        async fn until(&self, ok: impl Fn(&FindingsSnapshot) -> bool) -> Arc<FindingsSnapshot> {
            let end = Instant::now() + Duration::from_secs(30);
            loop {
                let s = self.findings.snapshot();
                if ok(&s) {
                    return s;
                }
                assert!(
                    Instant::now() < end,
                    "epoch {} version {} pending {} flows {}",
                    s.epoch,
                    s.version,
                    s.pending,
                    s.by_flow.len()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// A completed flow whose response names a server version (a finding).
    fn leaky(store: &FlowStore, host: &str) -> FlowId {
        add_flow(
            store,
            host,
            b"",
            vec![header("server", "nginx/1.18.0")],
            b"",
            false,
        )
    }

    fn settled(s: &FindingsSnapshot, ids: &[FlowId]) -> bool {
        s.pending == 0 && ids.iter().all(|id| s.by_flow.contains_key(id))
    }

    #[tokio::test]
    async fn each_completed_flow_is_checked_once() {
        let rig = Rig::new();
        let a = leaky(&rig.store, "a.test");
        let b = leaky(&rig.store, "b.test");
        let clean = add_flow(&rig.store, "c.test", b"", vec![], b"", false);
        rig.start();
        // A second start is ignored: one worker.
        rig.start();
        let s = rig.until(|s| settled(s, &[a, b])).await;
        assert!(!s.by_flow.contains_key(&clean), "a clean flow has none");
        assert_eq!(s.epoch, 1);
        assert!(
            s.by_flow[&a]
                .iter()
                .any(|f| f.kind == FindingKind::ServerVersion)
        );
        let later = leaky(&rig.store, "d.test");
        rig.until(|s| settled(s, &[a, b, later])).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        let mut checked = rig.findings.checked_log();
        checked.sort_unstable();
        assert_eq!(checked, vec![a, b, clean, later], "each once");
        // FindingsChanged at most every 500 ms.
        let times = rig.emitted.lock().unwrap().clone();
        assert!(!times.is_empty());
        for w in times.windows(2) {
            assert!(
                w[1] - w[0] >= Duration::from_millis(450),
                "{:?}",
                w[1] - w[0]
            );
        }
        rig.findings.quit().await;
        assert_eq!(rig.findings.running(), 0);
        rig.start();
        assert_eq!(rig.findings.running(), 0, "none after quit");
    }

    #[tokio::test]
    async fn pending_flows_are_checked_when_complete() {
        let rig = Rig::new();
        let done = leaky(&rig.store, "a.test");
        let open = add_flow(&rig.store, "b.test", b"", vec![], b"", true);
        rig.start();
        let s = rig.until(|s| settled(s, &[done])).await;
        assert!(!s.by_flow.contains_key(&open), "still under way");
        assert!(!rig.findings.checked_log().contains(&open));
        finish(
            &rig.store,
            open,
            vec![header("x-powered-by", "PHP/8.1.2")],
            b"",
        );
        let s = rig.until(|s| settled(s, &[done, open])).await;
        assert!(
            s.by_flow[&open]
                .iter()
                .any(|f| f.kind == FindingKind::ServerVersion)
        );
    }

    #[tokio::test]
    async fn store_epoch_change_resets_findings() {
        let rig = Rig::new();
        let old = leaky(&rig.store, "a.test");
        rig.start();
        rig.until(|s| settled(s, &[old])).await;
        // A cleared store: what was found goes.
        rig.store.clear();
        let new = leaky(&rig.store, "b.test");
        let s = rig
            .until(|s| settled(s, &[new]) && !s.by_flow.contains_key(&old))
            .await;
        assert_eq!(s.by_flow.len(), 1);
        assert_eq!(s.epoch, 1);
        // Another store shown (a loaded session): results of its epoch only.
        let dir = tempfile::tempdir().unwrap();
        let other = Arc::new(FlowStore::new(dir.path().join("s"), StoreLimits::default()));
        let theirs = leaky(&other, "c.test");
        add_flow(&other, "d.test", b"", vec![], b"", false);
        let version = s.version;
        *rig.shown.lock().unwrap() = (Arc::clone(&other), 2);
        let s = rig.until(|s| s.epoch == 2 && settled(s, &[theirs])).await;
        assert!(s.version > version);
        assert_eq!(s.by_flow.keys().copied().collect::<Vec<_>>(), [theirs]);
    }

    /// The worker runs on blocking workers: the runtime's one thread keeps
    /// answering other work while 50 000 flows are checked.
    #[tokio::test(flavor = "current_thread")]
    async fn findings_worker_is_off_the_command_loop() {
        let rig = Rig::new();
        let mut leaks = Vec::new();
        for i in 0..50_000 {
            if i % 100 == 0 {
                leaks.push(leaky(&rig.store, &format!("h{i}.test")));
            } else {
                add_flow(&rig.store, &format!("h{i}.test"), b"q", vec![], b"q", false);
            }
        }
        let t = Instant::now();
        rig.start();
        assert!(
            t.elapsed() < Duration::from_millis(200),
            "{:?}",
            t.elapsed()
        );
        let answered = tokio::spawn(async { "answered" });
        assert_eq!(answered.await.unwrap(), "answered");
        let s = rig.findings.snapshot();
        assert!(s.pending > 0 || s.version == 0, "not done yet");
        let s = rig.until(|s| settled(s, &leaks)).await;
        assert_eq!(s.by_flow.len(), 500);
    }

    struct Tags(HashMap<FlowId, Vec<FindingTag>>);

    impl FlowFacts for Tags {
        fn findings(&self, id: FlowId) -> Option<&[FindingTag]> {
            self.0.get(&id).map(Vec::as_slice)
        }
    }

    fn finding(kind: FindingKind, side: Side, at: Where) -> Finding {
        Finding {
            kind,
            side,
            at,
            rule: kind.id(),
        }
    }

    fn summary(id: u64, scheme: &str, path: &str) -> FlowSummary {
        let mut s = flow(scheme, path, &[], &[]).summary;
        s.id = FlowId(id);
        s.seq = id;
        s
    }

    #[test]
    fn is_finding_and_finding_kind_filter() {
        let snap = FindingsSnapshot {
            epoch: 1,
            version: 1,
            by_flow: HashMap::from([
                (
                    FlowId(1),
                    vec![finding(
                        FindingKind::ServerVersion,
                        Side::Response,
                        Where::Header("server".into()),
                    )],
                ),
                (
                    FlowId(2),
                    vec![
                        finding(FindingKind::Cleartext, Side::Request, Where::Url),
                        finding(
                            FindingKind::CookieNoSecure,
                            Side::Response,
                            Where::Cookie("a".into()),
                        ),
                        finding(
                            FindingKind::CookieNoSecure,
                            Side::Response,
                            Where::Cookie("b".into()),
                        ),
                    ],
                ),
            ]),
            pending: 0,
        };
        let tags = Tags(snap.tags());
        assert_eq!(
            tags.0[&FlowId(2)],
            [FindingTag("cleartext"), FindingTag("cookie-no-secure")],
            "one tag per kind"
        );
        let rows = [
            summary(1, "https", "/a"),
            summary(2, "http", "/b"),
            summary(3, "https", "/c"),
        ];
        let hits = |text: &str, facts: &dyn FlowFacts| -> Vec<u64> {
            let (q, errors) = FlowQuery::parse(text);
            assert!(errors.is_empty(), "{text}: {errors:?}");
            rows.iter()
                .filter(|r| q.matches_with(r, facts))
                .map(|r| r.id.0)
                .collect()
        };
        assert_eq!(hits("is:finding", &tags), [1, 2]);
        assert_eq!(hits("-is:finding", &tags), [3]);
        assert_eq!(hits("finding:cleartext", &tags), [2]);
        assert_eq!(hits("finding:Server-Version", &tags), [1]);
        assert_eq!(hits("-finding:cleartext", &tags), [1, 3]);
        assert_eq!(hits("finding:cookie-no-secure path:/b", &tags), [2]);
        assert_eq!(hits("is:finding", &crate::NoFacts), Vec::<u64>::new());
        let (_, errors) = FlowQuery::parse("finding:nope");
        assert_eq!(errors.len(), 1);
        assert!(errors[0].reason.contains("cleartext"), "{errors:?}");
        assert!(crate::FLOW_QUERY_KEYS.contains(&"finding"));
        assert!(crate::FLOW_IS_VALUES.contains(&"finding"));
    }

    fn snap_of(flows: &[(&FlowDetail, Vec<Finding>)]) -> FindingsSnapshot {
        FindingsSnapshot {
            epoch: 1,
            version: 1,
            by_flow: flows
                .iter()
                .map(|(d, f)| (d.summary.id, f.clone()))
                .collect(),
            pending: 0,
        }
    }

    #[test]
    fn report_has_no_secret_values() {
        let mut d = flow(
            "https",
            "/v1/login?access_token=tokVALUE9f8e7d6c5b&page=1", // secret-scan:allow
            &[("Cookie", "sessionid=CKVALUE1234567")],          // secret-scan:allow
            &[
                ("Set-Cookie", "sid=SETCKVALUE98765; Path=/"), // secret-scan:allow
                ("Server", "nginx/1.18.0"),
            ],
        );
        d.summary.package = Some("com.example.leaky".into());
        let res = r#"{"k":"AKIAQWERTYUIOPASDFGH"}"#; // secret-scan:allow
        let found = check(&d, "", res);
        for kind in [
            FindingKind::Secret,
            FindingKind::TokenInUrl,
            FindingKind::CookieNoSecure,
            FindingKind::ServerVersion,
        ] {
            assert!(found.iter().any(|f| f.kind == kind), "{kind:?}: {found:?}");
        }
        let snap = snap_of(&[(&d, found)]);
        let md = findings_report(&snap, std::slice::from_ref(&d.summary), None, "9.8.7");
        for value in [
            "tokVALUE9f8e7d6c5b",   // secret-scan:allow
            "CKVALUE1234567",       // secret-scan:allow
            "SETCKVALUE98765",      // secret-scan:allow
            "AKIAQWERTYUIOPASDFGH", // secret-scan:allow
            "nginx/1.18.0",
        ] {
            assert!(!md.contains(value), "{value} in\n{md}");
        }
        assert!(md.starts_with("# Findings report\n"), "{md}");
        for part in [
            "9.8.7",
            "| Finding | Severity | Flows | Apps |",
            "Secret or personal data",
            "Token in the URL",
            "High",
            "Medium",
            "`com.example.leaky`",
            "`POST`",
            "https://api.example.com/v1/login?",
            "page=1",
            "cookie `sid`",
        ] {
            assert!(md.contains(part), "{part} not in\n{md}");
        }
        // Another device's report has none of them.
        let md = findings_report(
            &snap,
            std::slice::from_ref(&d.summary),
            Some("Tablet"),
            "9.8.7",
        );
        assert!(md.contains("No findings"), "{md}");
        assert!(!md.contains("com.example.leaky"), "{md}");
    }

    #[tokio::test]
    async fn export_findings_writes_the_report_of_the_store_shown() {
        let rig = Rig::new();
        let id = leaky(&rig.store, "a.test");
        rig.start();
        let snap = rig.until(|s| settled(s, &[id])).await;
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("findings.md");
        let path = crate::proxy::export_findings(
            Arc::clone(&rig.shown),
            Arc::clone(&snap),
            1,
            Some("Phone".into()),
            dest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(path, dest);
        let md = std::fs::read_to_string(&dest).unwrap();
        assert!(md.contains("Server version revealed"), "{md}");
        assert!(md.contains("device `Phone`"), "{md}");
        // Another store shown: nothing is written.
        let other = dir.path().join("other.md");
        let err =
            crate::proxy::export_findings(Arc::clone(&rig.shown), snap, 2, None, other.clone())
                .await
                .unwrap_err();
        assert_eq!(err, crate::TRAFFIC_CHANGED_SAVE);
        assert!(!other.exists());
        rig.findings.quit().await;
    }

    #[test]
    fn report_caps_groups_at_50() {
        let flows: Vec<FlowDetail> = (1..=60)
            .map(|i| {
                let mut d = flow("http", &format!("/p{i}"), &[], &[]);
                d.summary.id = FlowId(i);
                d.summary.package = Some("com.example.app".into());
                d
            })
            .collect();
        let pairs: Vec<(&FlowDetail, Vec<Finding>)> =
            flows.iter().map(|d| (d, check(d, "", ""))).collect();
        assert!(
            pairs
                .iter()
                .all(|(_, f)| f.iter().any(|f| f.kind == FindingKind::Cleartext))
        );
        let snap = snap_of(&pairs);
        let rows: Vec<FlowSummary> = flows.iter().map(|d| d.summary.clone()).collect();
        let md = findings_report(&snap, &rows, Some("Phone"), "1.0.0");
        let lines = md
            .lines()
            .filter(|l| l.starts_with("- `POST` `http://api.example.com/p"))
            .count();
        assert_eq!(lines, 50, "{md}");
        assert!(md.contains("- and 10 more"), "{md}");
        assert!(
            md.contains("| Cleartext HTTP | Medium | 60 | `com.example.app` |"),
            "{md}"
        );
    }
}
