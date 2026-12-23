//! Passive finding checks: what one completed flow shows about the app or
//! its server, read from the flow's URL, headers and bodies (as the
//! analysis reads them, at most 1 MiB a side). Nothing is sent or changed.
//!
//! A [`Finding`] holds no matched text: its kind, the side, where it was
//! (the URL, a query parameter, header or cookie name, a missing header, a
//! body field's name, or the body) and the id of the rule that matched. Names are cut to 64 characters and made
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
use crate::technology::{self, TechCategory};
use aemu_proxy::{FlowDetail, FlowId, FlowState, FlowStore, FlowSummary, Header, REDACTED, Side};
use base64::Engine as _;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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

/// What a check found. Declared in [`FindingKind::ALL`] order (the report
/// sorts equal severities by it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FindingKind {
    Secret,
    Cleartext,
    TokenInUrl,
    CredentialsInUrl,
    BasicAuth,
    LocationSent,
    JwtAlgNone,
    JwtNoExpiry,
    JwtLongLived,
    VerboseError,
    ServerVersion,
    Technology,
    InternalIpDisclosure,
    BucketListing,
    FirebaseOpenDatabase,
    CookieNoSecure,
    CookieNoHttpOnly,
    CookieSameSiteNoneInsecure,
    SensitiveResponseCacheable,
    CorsAnyWithCredentials,
    CorsReflectedWithCredentials,
    CorsNullOrigin,
    OpenRedirectCandidate,
    MissingHsts,
    HtmlMissingSecurityHeaders,
    MixedContent,
    GraphqlIntrospection,
    GraphqlFieldSuggestions,
}

impl FindingKind {
    /// Every kind, in the order the Findings view lists them, grouped by
    /// theme: credentials and personal data in requests, tokens, what the
    /// server reveals, cookies and caching, cross-origin rules and
    /// redirects, HTML pages, GraphQL.
    pub const ALL: [FindingKind; 28] = [
        FindingKind::Secret,
        FindingKind::Cleartext,
        FindingKind::TokenInUrl,
        FindingKind::CredentialsInUrl,
        FindingKind::BasicAuth,
        FindingKind::LocationSent,
        FindingKind::JwtAlgNone,
        FindingKind::JwtNoExpiry,
        FindingKind::JwtLongLived,
        FindingKind::VerboseError,
        FindingKind::ServerVersion,
        FindingKind::Technology,
        FindingKind::InternalIpDisclosure,
        FindingKind::BucketListing,
        FindingKind::FirebaseOpenDatabase,
        FindingKind::CookieNoSecure,
        FindingKind::CookieNoHttpOnly,
        FindingKind::CookieSameSiteNoneInsecure,
        FindingKind::SensitiveResponseCacheable,
        FindingKind::CorsAnyWithCredentials,
        FindingKind::CorsReflectedWithCredentials,
        FindingKind::CorsNullOrigin,
        FindingKind::OpenRedirectCandidate,
        FindingKind::MissingHsts,
        FindingKind::HtmlMissingSecurityHeaders,
        FindingKind::MixedContent,
        FindingKind::GraphqlIntrospection,
        FindingKind::GraphqlFieldSuggestions,
    ];

    /// The kind's id in kebab case (the `finding:` filter value).
    pub fn id(self) -> &'static str {
        match self {
            FindingKind::Secret => "secret",
            FindingKind::Cleartext => "cleartext",
            FindingKind::TokenInUrl => "token-in-url",
            FindingKind::CredentialsInUrl => "credentials-in-url",
            FindingKind::BasicAuth => "basic-auth",
            FindingKind::LocationSent => "location-sent",
            FindingKind::JwtAlgNone => "jwt-alg-none",
            FindingKind::JwtNoExpiry => "jwt-no-expiry",
            FindingKind::JwtLongLived => "jwt-long-lived",
            FindingKind::VerboseError => "verbose-error",
            FindingKind::ServerVersion => "server-version",
            FindingKind::Technology => "technology",
            FindingKind::InternalIpDisclosure => "internal-ip-disclosure",
            FindingKind::BucketListing => "bucket-listing",
            FindingKind::FirebaseOpenDatabase => "firebase-open-database",
            FindingKind::CookieNoSecure => "cookie-no-secure",
            FindingKind::CookieNoHttpOnly => "cookie-no-httponly",
            FindingKind::CookieSameSiteNoneInsecure => "cookie-samesite-none-insecure",
            FindingKind::SensitiveResponseCacheable => "sensitive-response-cacheable",
            FindingKind::CorsAnyWithCredentials => "cors-any-with-credentials",
            FindingKind::CorsReflectedWithCredentials => "cors-reflected-with-credentials",
            FindingKind::CorsNullOrigin => "cors-null-origin",
            FindingKind::OpenRedirectCandidate => "open-redirect-candidate",
            FindingKind::MissingHsts => "missing-hsts",
            FindingKind::HtmlMissingSecurityHeaders => "html-missing-security-headers",
            FindingKind::MixedContent => "mixed-content",
            FindingKind::GraphqlIntrospection => "graphql-introspection",
            FindingKind::GraphqlFieldSuggestions => "graphql-field-suggestions",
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
            FindingKind::CredentialsInUrl => "Credentials in the URL",
            FindingKind::BasicAuth => "HTTP Basic authentication",
            FindingKind::LocationSent => "Location sent",
            FindingKind::JwtAlgNone => "JWT with alg none",
            FindingKind::JwtNoExpiry => "JWT without expiry",
            FindingKind::JwtLongLived => "Long-lived JWT",
            FindingKind::VerboseError => "Verbose error",
            FindingKind::ServerVersion => "Server version revealed",
            FindingKind::Technology => "Technology detected",
            FindingKind::InternalIpDisclosure => "Internal IP address revealed",
            FindingKind::BucketListing => "Storage bucket listing",
            FindingKind::FirebaseOpenDatabase => "Firebase database readable without auth",
            FindingKind::CookieNoSecure => "Cookie without Secure",
            FindingKind::CookieNoHttpOnly => "Cookie without HttpOnly",
            FindingKind::CookieSameSiteNoneInsecure => "SameSite=None cookie without Secure",
            FindingKind::SensitiveResponseCacheable => "Sensitive response may be cached",
            FindingKind::CorsAnyWithCredentials => "CORS any origin with credentials",
            FindingKind::CorsReflectedWithCredentials => "CORS reflected origin with credentials",
            FindingKind::CorsNullOrigin => "CORS allows the null origin",
            FindingKind::OpenRedirectCandidate => "Possible open redirect",
            FindingKind::MissingHsts => "HTML page without HSTS",
            FindingKind::HtmlMissingSecurityHeaders => "HTML page without CSP or frame protection",
            FindingKind::MixedContent => "Mixed content",
            FindingKind::GraphqlIntrospection => "GraphQL introspection answered",
            FindingKind::GraphqlFieldSuggestions => "GraphQL field suggestions",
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
            FindingKind::CredentialsInUrl => {
                "A password or user info is in the URL, where it ends up in logs, proxies and \
                 history. Send credentials in the body of a POST or in a header."
            }
            FindingKind::BasicAuth => {
                "The request sends a reusable user name and password (Basic) with every call. \
                 Prefer short-lived tokens, and never over plain HTTP."
            }
            FindingKind::LocationSent => {
                "The request carries a latitude and longitude. Check that the app asked for \
                 location, needs this precision, and says so in its privacy policy."
            }
            FindingKind::JwtAlgNone => {
                "A JSON Web Token says it is not signed (alg none). If the server accepts it, \
                 anyone can forge tokens. Check that the server refuses unsigned tokens."
            }
            FindingKind::JwtNoExpiry => {
                "A JSON Web Token has no exp claim, so it stays valid until the key changes. \
                 Give tokens a short lifetime."
            }
            FindingKind::JwtLongLived => {
                "A JSON Web Token sent by the app stays valid for more than 30 days, so a \
                 stolen copy is useful for long. Use short-lived tokens and refresh them."
            }
            FindingKind::VerboseError => {
                "The response shows a stack trace or a database error, which tells an attacker \
                 about the code and its queries. Show a generic error instead."
            }
            FindingKind::ServerVersion => {
                "A Server or X-Powered-By header names a software version, which helps match \
                 known vulnerabilities. Leave the version out."
            }
            FindingKind::Technology => {
                "The traffic shows which server, edge, framework, backend or SDK is in use. Not a \
                 flaw by itself: check versions against known vulnerabilities, and list the SDKs \
                 in the privacy policy."
            }
            FindingKind::InternalIpDisclosure => {
                "A response names a private network address, which maps the server's internal \
                 network. Leave internal addresses out of headers and bodies."
            }
            FindingKind::BucketListing => {
                "A cloud storage bucket (S3, Google Cloud Storage or Azure) answered with a list \
                 of its files. Turn off public listing and check what the files hold."
            }
            FindingKind::FirebaseOpenDatabase => {
                "A Firebase Realtime Database returned data to a request without any \
                 authentication. Check its security rules: anyone may read this path."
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
            FindingKind::SensitiveResponseCacheable => {
                "A signed-in or cookie-setting response has no Cache-Control no-store or \
                 private, so a cache may keep it on disk or share it. Add Cache-Control: \
                 no-store."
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
            FindingKind::OpenRedirectCandidate => {
                "The server redirected to another site named in a query parameter. Check in the \
                 Repeater whether any site is accepted; allow only known targets."
            }
            FindingKind::MissingHsts => {
                "An HTTPS page has no Strict-Transport-Security header, so a first visit can be \
                 downgraded to plain HTTP. Add HSTS."
            }
            FindingKind::HtmlMissingSecurityHeaders => {
                "An HTML page lacks a Content-Security-Policy or protection against framing \
                 (X-Frame-Options or CSP frame-ancestors). Add the missing headers."
            }
            FindingKind::MixedContent => {
                "An HTTPS page loads a script, frame, style sheet or image over plain HTTP, \
                 which the network can read or change. Load everything over HTTPS."
            }
            FindingKind::GraphqlIntrospection => {
                "The GraphQL server answered an introspection query, so its whole schema is \
                 readable. Turn introspection off in production."
            }
            FindingKind::GraphqlFieldSuggestions => {
                "A GraphQL error suggests field names (\"Did you mean\"), which reveals the \
                 schema even with introspection off. Turn suggestions off in production."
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
            | FindingKind::CorsReflectedWithCredentials
            | FindingKind::FirebaseOpenDatabase => Severity::High,
            FindingKind::Cleartext
            | FindingKind::TokenInUrl
            | FindingKind::CredentialsInUrl
            | FindingKind::CorsNullOrigin
            | FindingKind::BucketListing
            | FindingKind::OpenRedirectCandidate => Severity::Medium,
            FindingKind::VerboseError
            | FindingKind::BasicAuth
            | FindingKind::JwtLongLived
            | FindingKind::InternalIpDisclosure
            | FindingKind::CookieNoSecure
            | FindingKind::CookieNoHttpOnly
            | FindingKind::CookieSameSiteNoneInsecure
            | FindingKind::SensitiveResponseCacheable
            | FindingKind::MixedContent
            | FindingKind::GraphqlIntrospection
            | FindingKind::GraphqlFieldSuggestions => Severity::Low,
            FindingKind::JwtNoExpiry
            | FindingKind::ServerVersion
            | FindingKind::Technology
            | FindingKind::CorsAnyWithCredentials
            | FindingKind::LocationSent
            | FindingKind::MissingHsts
            | FindingKind::HtmlMissingSecurityHeaders => Severity::Info,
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
    /// A header (or header feature) the response lacks; a fixed name.
    Missing(String),
    /// A field of a JSON or form body, by its key.
    Field(String),
    /// A technology (its name is the finding's rule): its category, the
    /// version when one was seen (plain, at most 32 characters) and the
    /// evidence, a fixed text naming a header, cookie, marker, host or path.
    Tech {
        category: TechCategory,
        version: Option<String>,
        evidence: &'static str,
    },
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
    /// A technology finding in words: "nginx 1.25.3 · Web server · Server
    /// header". `None` for other kinds.
    pub fn detail(&self) -> Option<String> {
        let Where::Tech {
            category,
            version,
            evidence,
        } = &self.at
        else {
            return None;
        };
        let name = match version {
            Some(v) => format!("{} {v}", self.rule),
            None => self.rule.to_owned(),
        };
        Some(format!("{name} · {} · {evidence}", category.label()))
    }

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
/// body is skipped. (The worker uses [`check_flow_and_technologies`].)
#[cfg(test)]
pub fn check_flow(
    d: &FlowDetail,
    req_body: &AnalysisBody,
    res_body: &AnalysisBody,
) -> Vec<Finding> {
    check_flow_and_technologies(d, req_body, res_body).0
}

/// [`check_flow`], and apart the technologies the flow shows
/// ([`FindingKind::Technology`], at most [`MAX_PER_KIND`], in table order):
/// they never count as the flow's findings.
pub fn check_flow_and_technologies(
    d: &FlowDetail,
    req_body: &AnalysisBody,
    res_body: &AnalysisBody,
) -> (Vec<Finding>, Vec<Finding>) {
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

    let sent = s.started.unix_timestamp();

    // The collector gathers every candidate, then sorts by severity and
    // only then keeps MAX_PER_KIND of each kind and MAX_FINDINGS_PER_FLOW.
    for (side, headers) in sides {
        for h in headers.iter().take(MAX_HEADERS) {
            let value = String::from_utf8_lossy(&h.value);
            let at = || Where::Header(plain_name(&h.name));
            jwt_checks(&value, side, sent, at, &mut c);
        }
    }
    for (side, text) in bodies {
        if let Some(text) = text {
            jwt_checks(text, side, sent, || Where::Body, &mut c);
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
    basic_auth(&d.req_headers, &mut c);
    location_sent(d, req_text, &mut c);
    internal_ips(d, res_text, &mut c);
    if let Some(text) = res_text {
        bucket_listing(d, text, &mut c);
        firebase_open(d, text, &mut c);
        graphql_suggestions(s, req_text, text, &mut c);
        mixed_content(d, text, &mut c);
    }
    cacheable(d, &mut c);
    open_redirect(d, &mut c);
    html_headers(d, &mut c);
    let tech = technology::detect(d, &bare_host(&s.host), res_text)
        .into_iter()
        .take(MAX_PER_KIND)
        .map(|hit| Finding {
            kind: FindingKind::Technology,
            side: hit.side,
            at: Where::Tech {
                category: hit.category,
                version: hit.version,
                evidence: hit.evidence,
            },
            rule: hit.name,
        })
        .collect();
    (c.finish(), tech)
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

/// What an IPv4 address looks like (each octet is checked by parsing).
const IPV4_PATTERN: &str = r"(?-u:\b)[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?-u:\b)";
/// What a unique local IPv6 address looks like (checked by parsing).
const IPV6_ULA_PATTERN: &str = r"(?i)(?-u:\b)f[cd][0-9a-f]{2}:[0-9a-f:]{1,36}";
/// An opening tag that loads something (its attributes are read after).
const LOAD_TAG_PATTERN: &str = r"(?i)<(?:script|iframe|link|img)\b[^<>]*>";
/// A `src` or `href` attribute with an `http://` URL.
const HTTP_ATTR_PATTERN: &str = r#"(?i)\s(?:src|href)\s*=\s*["']?\s*http://"#;
/// A `<link>` that loads something (not `canonical`, `alternate`, ...).
const LINK_REL_PATTERN: &str =
    r#"(?i)\srel\s*=\s*["']?[^"'>]*\b(?:stylesheet|icon|preload|modulepreload|manifest)\b"#;
/// A latitude key in a JSON body (looked for before it is parsed).
const LAT_KEY_PATTERN: &str = r#"(?i)"(?:lat|latitude)"\s*:"#;

struct Compiled {
    jwt: Regex,
    verbose: RegexSet,
    ipv4: Regex,
    ipv6: Regex,
    load_tag: Regex,
    http_attr: Regex,
    link_rel: Regex,
    lat_key: Regex,
}

/// A regex with this module's size limits. The patterns are constants
/// covered by tests, so a failure here is a bug.
#[allow(clippy::expect_used)]
fn small_regex(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .expect("finding pattern compiles")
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
        ipv4: small_regex(IPV4_PATTERN),
        ipv6: small_regex(IPV6_ULA_PATTERN),
        load_tag: small_regex(LOAD_TAG_PATTERN),
        http_attr: small_regex(HTTP_ATTR_PATTERN),
        link_rel: small_regex(LINK_REL_PATTERN),
        lat_key: small_regex(LAT_KEY_PATTERN),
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

/// What a readable JWT says. No claim value is kept but the two times.
#[derive(Debug, Clone, Copy, PartialEq)]
struct JwtFacts {
    alg_none: bool,
    has_exp: bool,
    /// `exp` and `iat` when they are finite numbers (seconds).
    exp: Option<f64>,
    iat: Option<f64>,
}

/// What a readable JWT says. `None` when the token is too big, not
/// base64url, or its header or payload isn't a JSON object (with a string
/// `alg` in the header).
fn read_jwt(token: &str) -> Option<JwtFacts> {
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
    let time = |claim: &str| {
        payload
            .get(claim)
            .and_then(serde_json::Value::as_f64)
            .filter(|t| t.is_finite())
    };
    Some(JwtFacts {
        alg_none: alg.eq_ignore_ascii_case("none"),
        has_exp: payload.contains_key("exp"),
        exp: time("exp"),
        iat: time("iat"),
    })
}

/// A token valid for longer than this is long-lived (30 days, in seconds).
const JWT_LONG_LIVED: f64 = 30.0 * 86_400.0;

/// JWT checks on one place: `alg: none`, no `exp`, and (in a request) a
/// lifetime over 30 days, from `iat` or else from `sent` (the flow's
/// start, Unix seconds).
fn jwt_checks(text: &str, side: Side, sent: i64, at: impl Fn() -> Where, c: &mut Collector) {
    if !text.contains("eyJ") {
        return;
    }
    let readable = compiled()
        .jwt
        .find_iter(text)
        .take(MAX_JWT_TRIES)
        .filter_map(|m| read_jwt(m.as_str()))
        .take(MAX_JWTS);
    // Some issuers write NumericDate in milliseconds: past year 5138 in
    // seconds, a time is read as milliseconds.
    let secs = |t: f64| if t > 1e11 { t / 1000.0 } else { t };
    for jwt in readable {
        if jwt.alg_none {
            c.add(FindingKind::JwtAlgNone, side, at(), "jwt-alg-none");
        }
        if !jwt.has_exp {
            c.add(FindingKind::JwtNoExpiry, side, at(), "jwt-no-exp");
        }
        if side == Side::Request
            && let Some(exp) = jwt.exp.map(secs)
            && exp - jwt.iat.map_or(sent as f64, secs) > JWT_LONG_LIVED
        {
            c.add(FindingKind::JwtLongLived, side, at(), "jwt-long-lived");
        }
    }
}

/// The URL's query, without the fragment.
fn query_of(path: &str) -> Option<&str> {
    let rest = path.split('#').next().unwrap_or(path);
    rest.split_once('?').map(|(_, q)| q)
}

/// `name=value` pairs of a query or form body, percent-decoded (`+` is a
/// space), at most [`MAX_PARAMS`]; empty pairs are skipped.
fn pairs(text: &str) -> impl Iterator<Item = (String, String)> + '_ {
    text.split('&')
        .filter(|p| !p.is_empty())
        .take(MAX_PARAMS)
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(name, true), percent_decode(value, true))
        })
}

/// The URL: credentials (user info before the host, password parameters),
/// tokens in query parameters (by name or by the secret rules), secrets
/// and JWTs in the path, query and fragment.
fn url_checks(s: &FlowSummary, c: &mut Collector) {
    let sent = s.started.unix_timestamp();
    // The live proxy records the host without user info; a loaded session
    // may keep it.
    if s.host
        .rsplit_once('@')
        .is_some_and(|(user, _)| !user.is_empty())
    {
        c.add(
            FindingKind::CredentialsInUrl,
            Side::Request,
            Where::Url,
            "url-userinfo",
        );
    }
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
    jwt_checks(&plain, Side::Request, sent, || Where::Url, c);
    let Some(query) = query else {
        return;
    };
    for (name, value) in pairs(query) {
        let at = || Where::Query(plain_name(&name));
        // A password parameter (`aemu_proxy::PASSWORD_PARAMS`) is
        // Credentials in the URL, not Token in the URL.
        if aemu_proxy::is_password_param(&name) {
            if !value.trim().is_empty() {
                c.add(
                    FindingKind::CredentialsInUrl,
                    Side::Request,
                    at(),
                    "password-param",
                );
            }
        } else if aemu_proxy::is_token_param(&name) && !value.trim().is_empty() {
            c.add(FindingKind::TokenInUrl, Side::Request, at(), "token-param");
        } else {
            for rule in secrets::rule_ids_in(&format!("{name}={value}")) {
                if is_reported(rule) {
                    c.add(FindingKind::TokenInUrl, Side::Request, at(), rule);
                }
            }
        }
        jwt_checks(&value, Side::Request, sent, at, c);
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

/// At most this many address-like matches are tried per place.
const MAX_IP_TRIES: usize = 256;
/// At most this many resource tags are read per page.
const MAX_TAGS: usize = 4096;
/// At most this many cookies are read per `Cookie` header.
const MAX_COOKIES: usize = 256;
/// At most this many JSON values are visited per body.
const MAX_JSON_NODES: usize = 100_000;
/// A bucket listing's root element is looked for in this many bytes.
const XML_HEAD: usize = 4096;

/// The first header named `name` is `text/html` (parameters ignored).
fn is_html(headers: &[Header]) -> bool {
    header(headers, "content-type").is_some_and(|(_, v)| {
        v.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/html")
    })
}

/// A 2xx status.
fn ok_status(s: &FlowSummary) -> bool {
    matches!(s.status, Some(200..=299))
}

/// The host without user info and port, lower case, without a final dot.
fn bare_host(host: &str) -> String {
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = match host.parse::<IpAddr>() {
        Ok(_) => host,
        Err(_) => strip_port(host),
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// At most `n` bytes of `text`, cut at a character boundary.
fn prefix(text: &str, n: usize) -> &str {
    let mut i = n.min(text.len());
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    text.get(..i).unwrap_or("")
}

/// `Authorization: Basic <credentials>` in the request.
fn basic_auth(headers: &[Header], c: &mut Collector) {
    for h in headers.iter().take(MAX_HEADERS) {
        if !h.name.eq_ignore_ascii_case("authorization") {
            continue;
        }
        let value = String::from_utf8_lossy(&h.value);
        let mut words = value.split_ascii_whitespace();
        if words
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("basic"))
            && words.next().is_some()
        {
            c.add(
                FindingKind::BasicAuth,
                Side::Request,
                Where::Header(plain_name(&h.name)),
                "basic-auth",
            );
        }
    }
}

/// A coordinate: a plain decimal number (no exponent, `NaN` or `inf`) of
/// at most `max` either way.
fn coordinate(text: &str, max: f64) -> Option<f64> {
    let t = text.trim();
    let plain = !t.is_empty()
        && t.len() <= 32
        && t.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.'));
    if !plain {
        return None;
    }
    let x: f64 = t.parse().ok()?;
    (x.is_finite() && x.abs() <= max).then_some(x)
}

/// The names of a latitude and a longitude among `pairs`, both numbers in
/// range and not both zero (an unset position).
fn coordinates(pairs: impl Iterator<Item = (String, String)>) -> Option<(String, String)> {
    let (mut lat, mut lon) = (None, None);
    for (name, value) in pairs {
        let n = name.trim();
        if lat.is_none() && (n.eq_ignore_ascii_case("lat") || n.eq_ignore_ascii_case("latitude")) {
            lat = coordinate(&value, 90.0).map(|x| (name, x));
        } else if lon.is_none()
            && ["lng", "lon", "longitude"]
                .iter()
                .any(|l| n.eq_ignore_ascii_case(l))
        {
            lon = coordinate(&value, 180.0).map(|x| (name, x));
        }
    }
    let ((lat_name, la), (lon_name, lo)) = (lat?, lon?);
    (la != 0.0 || lo != 0.0).then_some((lat_name, lon_name))
}

/// A latitude and longitude in one object of a JSON body (an explicit
/// stack, at most [`MAX_JSON_NODES`] values).
fn json_coordinates(body: &str) -> Option<(String, String)> {
    use serde_json::Value;
    // serde_json stops at 128 levels of nesting with an error.
    let root: Value = serde_json::from_str(body).ok()?;
    let mut stack = vec![&root];
    let mut visited = 0;
    while let Some(v) = stack.pop() {
        visited += 1;
        if visited > MAX_JSON_NODES {
            return None;
        }
        match v {
            Value::Object(m) => {
                let scalars = m.iter().take(MAX_PARAMS).filter_map(|(k, v)| match v {
                    Value::Number(n) => Some((k.clone(), n.to_string())),
                    Value::String(s) if s.len() <= 32 => Some((k.clone(), s.clone())),
                    _ => None,
                });
                if let Some(found) = coordinates(scalars) {
                    return Some(found);
                }
                stack.extend(m.values().take(MAX_PARAMS));
            }
            Value::Array(a) => stack.extend(a.iter().take(MAX_PARAMS)),
            _ => {}
        }
    }
    None
}

/// A latitude and longitude in the request's query, form body or JSON
/// body. Names only.
fn location_sent(d: &FlowDetail, req: Option<&str>, c: &mut Collector) {
    let mut found = |pair: Option<(String, String)>, at: fn(String) -> Where| {
        if let Some((lat, lon)) = pair {
            for name in [lat, lon] {
                c.add(
                    FindingKind::LocationSent,
                    Side::Request,
                    at(plain_name(&name)),
                    "location",
                );
            }
        }
    };
    if let Some(q) = query_of(&d.summary.path) {
        found(coordinates(pairs(q)), Where::Query);
    }
    let Some(body) = req else {
        return;
    };
    let ct = header(&d.req_headers, "content-type")
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    if ct.starts_with("application/x-www-form-urlencoded") {
        found(coordinates(pairs(body)), Where::Field);
    } else if ct.contains("json") && compiled().lat_key.is_match(body) {
        found(json_coordinates(body), Where::Field);
    }
}

/// Whether the request went to an internal address (or a local name),
/// where internal addresses in the answer are expected.
fn host_is_internal(host: &str) -> bool {
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let bare = host
        .strip_prefix('[')
        .and_then(|r| r.split_once(']'))
        .map_or(host, |(a, _)| a);
    let ip = bare
        .parse::<IpAddr>()
        .ok()
        .or_else(|| strip_port(bare).parse().ok());
    match ip {
        Some(IpAddr::V4(v4)) => {
            v4.is_private() || v4.is_link_local() || v4.is_loopback() || v4.is_unspecified()
        }
        Some(IpAddr::V6(v6)) => {
            let [first, ..] = v6.segments();
            is_ula(v6) || first & 0xffc0 == 0xfe80 || v6.is_loopback() || v6.is_unspecified()
        }
        None => {
            let name = bare.trim_end_matches('.').to_ascii_lowercase();
            name == "localhost"
                || [".localhost", ".local", ".internal"]
                    .iter()
                    .any(|s| name.ends_with(s))
        }
    }
}

/// A unique local IPv6 address (fc00::/7).
fn is_ula(ip: Ipv6Addr) -> bool {
    let [first, ..] = ip.segments();
    first & 0xfe00 == 0xfc00
}

/// Whether the dotted number ending at `start` of `b` is a version: after
/// `version`, `ver`, `build` or `v` (a whole word, any case), then `=`,
/// `:`, `"`, `/` or spaces (`version=`, `"version": "`, `build /`).
fn after_version_word(b: &[u8], start: usize) -> bool {
    let head = b.get(start.saturating_sub(24)..start).unwrap_or(&[]);
    let gap = head
        .iter()
        .rev()
        .take_while(|c| matches!(c, b'=' | b':' | b'"' | b'\'' | b'/' | b' ' | b'\t'))
        .count();
    let word_end = head.len() - gap;
    let marked = head
        .get(word_end..)
        .is_some_and(|g| g.iter().any(|c| matches!(c, b'=' | b':' | b'"' | b'/')));
    if !marked {
        return false;
    }
    let before = head.get(..word_end).unwrap_or(&[]);
    let len = before
        .iter()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
        .count();
    let word = before.get(word_end - len..).unwrap_or(&[]);
    ["version", "ver", "build", "v"]
        .iter()
        .any(|w| word.eq_ignore_ascii_case(w.as_bytes()))
}

/// The emulator's own network (10.0.2.0/24): the device's own address,
/// its gateway and DNS, not something the server disclosed.
fn emulator_net(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [10, 0, 2, _])
}

/// Whether `text` names an RFC 1918, 169.254/16 or fc00::/7 address: a
/// whole dotted quad (each octet 0-255, not part of a longer dotted
/// number, not a version, not the emulator's own network) or a whole
/// IPv6 address that parses.
fn names_internal_ip(text: &str) -> bool {
    let k = compiled();
    let b = text.as_bytes();
    let before = |i: usize| i.checked_sub(1).and_then(|j| b.get(j)).copied();
    let v4 = k.ipv4.find_iter(text).take(MAX_IP_TRIES).any(|m| {
        let longer = before(m.start()) == Some(b'.')
            || (b.get(m.end()) == Some(&b'.')
                && b.get(m.end() + 1).is_some_and(u8::is_ascii_digit));
        !longer
            && !after_version_word(b, m.start())
            && m.as_str()
                .parse::<Ipv4Addr>()
                .is_ok_and(|ip| (ip.is_private() || ip.is_link_local()) && !emulator_net(ip))
    });
    v4 || k.ipv6.find_iter(text).take(MAX_IP_TRIES).any(|m| {
        let longer = matches!(before(m.start()), Some(b':' | b'.'))
            || b.get(m.end())
                .is_some_and(|c| *c == b':' || c.is_ascii_hexdigit());
        !longer && m.as_str().parse::<Ipv6Addr>().is_ok_and(is_ula)
    })
}

/// Internal addresses in response headers and the response body, unless
/// the request itself went to an internal host.
fn internal_ips(d: &FlowDetail, res: Option<&str>, c: &mut Collector) {
    if host_is_internal(&d.summary.host) {
        return;
    }
    for h in d.res_headers.iter().take(MAX_HEADERS) {
        if names_internal_ip(&String::from_utf8_lossy(&h.value)) {
            c.add(
                FindingKind::InternalIpDisclosure,
                Side::Response,
                Where::Header(plain_name(&h.name)),
                "internal-ip",
            );
        }
    }
    if res.is_some_and(names_internal_ip) {
        c.add(
            FindingKind::InternalIpDisclosure,
            Side::Response,
            Where::Body,
            "internal-ip",
        );
    }
}

/// The start of an XML document's root element: a byte order mark,
/// whitespace, the declaration, comments and a doctype skipped.
fn xml_root(text: &str) -> &str {
    let mut t = text.trim_start_matches('\u{feff}').trim_start();
    for _ in 0..8 {
        let end = if t.starts_with("<?") {
            t.find("?>").map(|i| i + 2)
        } else if t.starts_with("<!--") {
            t.find("-->").map(|i| i + 3)
        } else if t.starts_with("<!") {
            t.find('>').map(|i| i + 1)
        } else {
            break;
        };
        let Some(end) = end else {
            return "";
        };
        t = t.get(end..).unwrap_or("").trim_start();
    }
    t
}

/// Whether the element at the start of `t` is `<name` (then a space, `>`
/// or `/`).
fn is_element(t: &str, name: &str) -> bool {
    t.strip_prefix('<')
        .and_then(|r| r.strip_prefix(name))
        .is_some_and(|r| r.starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/'))
}

/// Whether the request was authorized: an `Authorization` header (SigV4,
/// a bearer token, …) or a signed URL (`X-Amz-Signature`,
/// `X-Goog-Signature`, an Azure SAS `sig`).
fn signed_request(d: &FlowDetail) -> bool {
    if header(&d.req_headers, "authorization").is_some_and(|(_, v)| !v.is_empty()) {
        return true;
    }
    query_of(&d.summary.path).is_some_and(|q| {
        pairs(q).any(|(n, v)| {
            let n = n.trim();
            !v.trim().is_empty()
                && ["x-amz-signature", "x-goog-signature", "sig"]
                    .iter()
                    .any(|s| n.eq_ignore_ascii_case(s))
        })
    })
}

/// A response that is an S3 or GCS (`ListBucketResult`) or Azure
/// (`EnumerationResults`) listing (the root element of the document) to a
/// request without authorization or a signature: a public listing.
fn bucket_listing(d: &FlowDetail, text: &str, c: &mut Collector) {
    if signed_request(d) {
        return;
    }
    let root = xml_root(prefix(text, XML_HEAD));
    let rule = if is_element(root, "ListBucketResult") {
        "s3-gcs-listing"
    } else if is_element(root, "EnumerationResults") {
        "azure-listing"
    } else {
        return;
    };
    c.add(
        FindingKind::BucketListing,
        Side::Response,
        Where::Body,
        rule,
    );
}

/// A Firebase Realtime Database REST read (`….json`) answered with data
/// without any authentication (no `auth` or `access_token` parameter, no
/// `Authorization` header).
fn firebase_open(d: &FlowDetail, text: &str, c: &mut Collector) {
    let s = &d.summary;
    if s.status != Some(200) {
        return;
    }
    let host = bare_host(&s.host);
    if !(host.ends_with(".firebaseio.com") || host.ends_with(".firebasedatabase.app")) {
        return;
    }
    let path = s.path.split(['?', '#']).next().unwrap_or("");
    if !path.to_ascii_lowercase().ends_with(".json") {
        return;
    }
    if header(&d.req_headers, "authorization").is_some() {
        return;
    }
    let authed = query_of(&s.path).is_some_and(|q| {
        pairs(q).any(|(n, _)| {
            let n = n.trim();
            n.eq_ignore_ascii_case("auth") || n.eq_ignore_ascii_case("access_token")
        })
    });
    if authed {
        return;
    }
    let body = text.trim_start_matches('\u{feff}').trim();
    let data = body.starts_with('{') || body.starts_with('[');
    let error = body
        .strip_prefix('{')
        .is_some_and(|r| r.trim_start().starts_with("\"error\""));
    if data && !error {
        c.add(
            FindingKind::FirebaseOpenDatabase,
            Side::Response,
            Where::Body,
            "firebase-open-read",
        );
    }
}

/// A GraphQL error answer (`"errors"`) that suggests field names. The flow
/// is GraphQL by its path or a `"query"` in the request body.
fn graphql_suggestions(s: &FlowSummary, req: Option<&str>, res: &str, c: &mut Collector) {
    if !res.contains("\"errors\"") {
        return;
    }
    let path = s.path.split(['?', '#']).next().unwrap_or("");
    let graphql = path.to_ascii_lowercase().contains("graphql")
        || req.is_some_and(|r| r.contains("\"query\""));
    let suggests = ["Did you mean \\\"", "Did you mean \"", "Did you mean '"]
        .iter()
        .any(|p| res.contains(p));
    if graphql && suggests {
        c.add(
            FindingKind::GraphqlFieldSuggestions,
            Side::Response,
            Where::Body,
            "graphql-suggestions",
        );
    }
}

/// An HTTPS HTML page with a script, frame, style sheet (or icon, preload,
/// manifest) or image loaded over `http://`. A bounded tag scan, no HTML
/// parser.
fn mixed_content(d: &FlowDetail, text: &str, c: &mut Collector) {
    if !d.summary.scheme.eq_ignore_ascii_case("https") || !is_html(&d.res_headers) {
        return;
    }
    let k = compiled();
    for m in k.load_tag.find_iter(text).take(MAX_TAGS) {
        let tag = m.as_str();
        let link = tag
            .get(1..5)
            .is_some_and(|n| n.eq_ignore_ascii_case("link"));
        if link && !k.link_rel.is_match(tag) {
            continue;
        }
        if k.http_attr.is_match(tag) {
            c.add(
                FindingKind::MixedContent,
                Side::Response,
                Where::Body,
                "mixed-content",
            );
            return;
        }
    }
}

/// A cookie name that looks like a session or auth cookie.
fn is_session_cookie(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    aemu_proxy::is_token_param(name)
        || ["sess", "auth", "token", "jwt"]
            .iter()
            .any(|w| lower.contains(w))
        || lower.ends_with("sid")
}

/// A 2xx answer to a GET that carried `Authorization` or a session cookie,
/// or that sets a session cookie, without `Cache-Control` `no-store` or
/// `private`.
/// Only GET answers are kept by caches; 204 has nothing to keep.
fn cacheable(d: &FlowDetail, c: &mut Collector) {
    let s = &d.summary;
    if !s.method.eq_ignore_ascii_case("GET") || !ok_status(s) || s.status == Some(204) {
        return;
    }
    let authorized = header(&d.req_headers, "authorization").is_some_and(|(_, v)| !v.is_empty());
    let session = d
        .req_headers
        .iter()
        .take(MAX_HEADERS)
        .filter(|h| h.name.eq_ignore_ascii_case("cookie"))
        .any(|h| {
            String::from_utf8_lossy(&h.value)
                .split(';')
                .take(MAX_COOKIES)
                .any(|p| {
                    p.split_once('=')
                        .is_some_and(|(n, v)| !v.trim().is_empty() && is_session_cookie(n.trim()))
                })
        });
    let sets = d
        .res_headers
        .iter()
        .take(MAX_HEADERS)
        .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
        .any(|h| {
            String::from_utf8_lossy(&h.value)
                .split(';')
                .next()
                .and_then(|p| p.split_once('='))
                .is_some_and(|(n, v)| {
                    is_session_cookie(n.trim()) && !v.trim().trim_matches('"').is_empty()
                })
        });
    if !(authorized || session || sets) {
        return;
    }
    let mut named = None;
    for h in d.res_headers.iter().take(MAX_HEADERS) {
        if !h.name.eq_ignore_ascii_case("cache-control") {
            continue;
        }
        named.get_or_insert_with(|| plain_name(&h.name));
        let value = String::from_utf8_lossy(&h.value);
        let kept_out = value.split(',').take(MAX_ATTRS).any(|dir| {
            let name = dir.split('=').next().unwrap_or("").trim();
            name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("private")
        });
        if kept_out {
            return;
        }
    }
    let at = named.map_or_else(|| Where::Missing("Cache-Control".into()), Where::Header);
    c.add(
        FindingKind::SensitiveResponseCacheable,
        Side::Response,
        at,
        "sensitive-cacheable",
    );
}

/// The host of an absolute (`http://`, `https://`) or scheme-relative
/// (`//`) URL, as [`bare_host`] gives it.
fn url_host(url: &str) -> Option<String> {
    let u = url.trim();
    let has = |p: &str| u.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p));
    let rest = if has("https://") {
        u.get(8..)?
    } else if has("http://") {
        u.get(7..)?
    } else if u.starts_with("//") {
        u.get(2..)?
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    let host = bare_host(authority);
    (!host.is_empty()).then_some(host)
}

/// Whether two hosts are one site: equal, or (names, not addresses) the
/// same last two labels.
///
/// A known limit, kept on purpose (no public suffix list in the app): on
/// shared hosting suffixes two strangers count as one site
/// (`a.herokuapp.com` and `b.herokuapp.com`, `*.github.io`,
/// `*.appspot.com`), so a redirect between them is missed; and under a
/// two-label suffix every site is one (`a.co.uk` and `b.co.uk`). The check
/// only errs toward silence.
fn same_site(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    if a.parse::<IpAddr>().is_ok() || b.parse::<IpAddr>().is_ok() {
        return false;
    }
    let site = |h: &str| -> Option<String> {
        let mut labels = h.rsplit('.');
        let (tld, sld) = (labels.next()?, labels.next()?);
        Some(format!("{sld}.{tld}").to_ascii_lowercase())
    };
    matches!((site(a), site(b)), (Some(x), Some(y)) if x == y)
}

/// A redirect to another site whose URL or host is a query parameter's
/// value: a candidate for an open redirect (checked in the Repeater).
fn open_redirect(d: &FlowDetail, c: &mut Collector) {
    let s = &d.summary;
    if !matches!(s.status, Some(300..=399)) {
        return;
    }
    let Some((_, location)) = header(&d.res_headers, "location") else {
        return;
    };
    let Some(target) = url_host(&location) else {
        return;
    };
    if same_site(&target, &bare_host(&s.host)) {
        return;
    }
    let Some(query) = query_of(&s.path) else {
        return;
    };
    let names: Vec<String> = pairs(query).map(|(n, _)| n.trim().to_owned()).collect();
    let has = |want: &[&str]| {
        names
            .iter()
            .any(|n| want.iter().any(|w| n.eq_ignore_ascii_case(w)))
    };
    // A sign-in protocol's return address: the server checks it against
    // what the client registered (OAuth and OIDC), or it is the SAML relay
    // state. Redirecting there is the protocol, not an open redirect.
    let oauth = has(&["client_id", "response_type", "id_token_hint"]);
    let saml = has(&["SAMLRequest", "SAMLResponse"]);
    for (name, value) in pairs(query) {
        let n = name.trim();
        let protocol = (oauth
            && ["redirect_uri", "post_logout_redirect_uri"]
                .iter()
                .any(|w| n.eq_ignore_ascii_case(w)))
            || (saml && n.eq_ignore_ascii_case("RelayState"));
        if protocol {
            continue;
        }
        let v = value.trim();
        if v.eq_ignore_ascii_case(&target) || url_host(v).is_some_and(|h| h == target) {
            c.add(
                FindingKind::OpenRedirectCandidate,
                Side::Response,
                Where::Query(plain_name(&name)),
                "open-redirect",
            );
        }
    }
}

/// What the missing frame protection is called in a finding.
const NO_FRAME_PROTECTION: &str = "X-Frame-Options or frame-ancestors";

/// A 2xx HTML page: no HSTS over HTTPS; no Content-Security-Policy; and
/// neither X-Frame-Options nor a CSP `frame-ancestors`. Each missing one
/// is a finding of its own, named.
fn html_headers(d: &FlowDetail, c: &mut Collector) {
    let s = &d.summary;
    let res = &d.res_headers;
    if !ok_status(s) || !is_html(res) {
        return;
    }
    if s.scheme.eq_ignore_ascii_case("https") && header(res, "strict-transport-security").is_none()
    {
        c.add(
            FindingKind::MissingHsts,
            Side::Response,
            Where::Missing("Strict-Transport-Security".into()),
            "missing-hsts",
        );
    }
    let csp: Vec<String> = res
        .iter()
        .take(MAX_HEADERS)
        .filter(|h| h.name.eq_ignore_ascii_case("content-security-policy"))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned())
        .filter(|v| !v.trim().is_empty())
        .collect();
    let frame_ancestors = csp.iter().any(|v| {
        v.split(';').take(MAX_ATTRS).any(|dir| {
            dir.split_ascii_whitespace()
                .next()
                .is_some_and(|n| n.eq_ignore_ascii_case("frame-ancestors"))
        })
    });
    if csp.is_empty() {
        c.add(
            FindingKind::HtmlMissingSecurityHeaders,
            Side::Response,
            Where::Missing("Content-Security-Policy".into()),
            "missing-csp",
        );
    }
    let xfo = header(res, "x-frame-options").is_some_and(|(_, v)| !v.is_empty());
    if !xfo && !frame_ancestors {
        c.add(
            FindingKind::HtmlMissingSecurityHeaders,
            Side::Response,
            Where::Missing(NO_FRAME_PROTECTION.into()),
            "missing-frame-protection",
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
    /// Technologies are never here: they don't mark a flow or count.
    pub by_flow: HashMap<FlowId, Vec<Finding>>,
    /// The technologies each flow shows ([`FindingKind::Technology`], at
    /// most `MAX_PER_KIND` per flow), on every flow that shows them; only
    /// `finding:technology` and the Technologies tables read them.
    pub tech: HashMap<FlowId, Vec<Finding>>,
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
            tech: w.tech.clone(),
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
    /// The technologies of each flow that shows any.
    tech: HashMap<FlowId, Vec<Finding>>,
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
            tech: HashMap::new(),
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
                    self.tech.clear();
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
                let before = (self.by_flow.len(), self.tech.len());
                self.by_flow.retain(|id, _| *id >= oldest);
                self.tech.retain(|id, _| *id >= oldest);
                self.seen.retain(|id| *id >= oldest);
                self.changed |= (self.by_flow.len(), self.tech.len()) != before;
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
        let (found, tech) = check_flow_and_technologies(&d, &req, &res);
        if !found.is_empty() {
            self.by_flow.insert(id, found);
        }
        if !tech.is_empty() {
            self.tech.insert(id, tech);
        }
    }
}

/// One technology on one host of one app, for the Technologies tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TechRow {
    /// The app's package label (`unknown` when not known), as recorded.
    pub package: String,
    /// The host, lower case, without user info or port (as recorded: make
    /// it plain before drawing).
    pub host: String,
    pub name: &'static str,
    pub category: TechCategory,
    pub version: Option<String>,
    pub evidence: &'static str,
}

/// The technologies of `snap` on `rows`, once per app, host and
/// technology (the first version seen kept), ordered by app, host,
/// category and name. Every flow keeps its own, so another app on the
/// same host, or a filter that hides the first flow, still has its rows.
pub fn technology_rows<'a>(
    snap: &FindingsSnapshot,
    rows: impl IntoIterator<Item = &'a FlowSummary>,
) -> Vec<TechRow> {
    let mut out: BTreeMap<(String, String, TechCategory, &'static str), TechRow> = BTreeMap::new();
    for r in rows {
        let Some(list) = snap.tech.get(&r.id) else {
            continue;
        };
        for f in list {
            let Where::Tech {
                category,
                version,
                evidence,
            } = &f.at
            else {
                continue;
            };
            let host = bare_host(&r.host);
            let package = r.package_label().to_owned();
            let row = out
                .entry((package.clone(), host.clone(), *category, f.rule))
                .or_insert_with(|| TechRow {
                    package,
                    host,
                    name: f.rule,
                    category: *category,
                    version: None,
                    evidence,
                });
            if row.version.is_none() {
                row.version.clone_from(version);
            }
        }
    }
    out.into_values().collect()
}

/// Rows of the report's Technologies table at most; the rest are counted.
const REPORT_TECH_ROWS: usize = 500;

/// Flows listed per kind and app in the report; the rest are counted.
pub const REPORT_GROUP_FLOWS: usize = 50;
/// Apps named per kind in the report's summary.
const REPORT_SUMMARY_APPS: usize = 5;
/// URLs in the report are cut to this many characters.
const REPORT_URL_CHARS: usize = 300;

/// A flow's URL for the report: masked as in a HAR export without
/// credentials (what the secret rules flag, the values of token and
/// password query parameters, never a path segment for its name alone),
/// without user info before the host.
fn report_url(s: &FlowSummary) -> String {
    crate::redacted_url(s, &secrets::has_secret)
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
        Where::Missing(n) => format!("missing {side} header {}", md_code(n, NAME_LIMIT)),
        Where::Field(n) => format!("{side} body field {}", md_code(n, NAME_LIMIT)),
        Where::Tech { evidence, .. } => (*evidence).to_owned(),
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
    if !kinds.is_empty() {
        md.push_str("| Finding | Severity | Flows | Apps |\n| --- | --- | ---: | --- |\n");
    }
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
                let url = report_url(s);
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
    let techs = technology_rows(snap, rows.iter().copied());
    if !techs.is_empty() {
        md.push_str(&format!(
            "\n## Technologies\n\n{}\n\n| App | Host | Technology | Version | Category | Evidence |\n| --- | --- | --- | --- | --- | --- |\n",
            FindingKind::Technology.advice()
        ));
        for t in techs.iter().take(REPORT_TECH_ROWS) {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                md_code(&t.package, 128),
                md_code(&t.host, 128),
                t.name,
                t.version
                    .as_deref()
                    .map_or_else(String::new, |v| md_code(v, 32)),
                t.category.label(),
                t.evidence
            ));
        }
        if techs.len() > REPORT_TECH_ROWS {
            md.push_str(&format!("\nand {} more\n", techs.len() - REPORT_TECH_ROWS));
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
                app_source: aemu_proxy::AppSource::Inferred,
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

    /// The technologies `check_flow_and_technologies` keeps apart.
    fn tech_of(d: &FlowDetail, req: &str, res: &str) -> Vec<Finding> {
        check_flow_and_technologies(d, &body(req), &body(res)).1
    }

    /// The findings and the technologies together (for `snap_of`).
    fn all(d: &FlowDetail, req: &str, res: &str) -> Vec<Finding> {
        let (mut f, t) = check_flow_and_technologies(d, &body(req), &body(res));
        f.extend(t);
        f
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
        let res = format!("{}{{\"k\":\"AKIAQWERTYUIOPASDFGH\"}}", "x ".repeat(5000)); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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
            "{} {{\"k\":\"AKIAQWERTYUIOPASDFGH\"}}", // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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
        let res = r#"{"k":"AKIAQWERTYUIOPASDFGH"}"#; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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
                ("X-Api-Key", "AKIAQWERTYUIOPASDFGH"), // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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
        let d = flow("https", "/v1/items?k=AKIAQWERTYUIOPASDFGH", &[], &[]); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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
        let f = check(&d, "", "");
        assert!(!kinds(&f).contains(&FindingKind::ServerVersion), "{f:?}");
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
            .map(|k| (k.as_str(), "AKIAQWERTYUIOPASDFGH")) // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
            .collect();
        req.push(("Authorization", auth.as_str()));
        let query: Vec<String> = (0..20)
            .map(|i| format!("sid{i}=AKIAQWERTYUIOPASDFGH")) // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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
        let (req, res) = (r#"{"page":2}"#, r#"{"items":[1,2,3],"next":null}"#);
        let f = check(&d, req, res);
        assert!(f.is_empty(), "{f:?}");
        // The server's name is a technology, kept apart.
        assert_eq!(
            techs(&tech_of(&d, req, res)),
            ["nginx · Web server · Server header"]
        );
        let unreadable = check_flow(
            &d,
            &AnalysisBody::Unsearchable("x"),
            &AnalysisBody::Bytes(vec![0, 159, 146, 150]),
        );
        assert_eq!(unreadable, f);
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
        let d = https(&[], &[("Set-Cookie", "AKIAQWERTYUIOPASDFGH=1; Secure")]); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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

    // ---- More passive checks ----

    fn get(mut d: FlowDetail) -> FlowDetail {
        d.summary.method = "GET".into();
        d
    }

    fn with_status(mut d: FlowDetail, status: u16) -> FlowDetail {
        d.summary.status = Some(status);
        d
    }

    fn with_host(mut d: FlowDetail, host: &str) -> FlowDetail {
        d.summary.host = host.into();
        d
    }

    fn has_kind(f: &[Finding], kind: FindingKind) -> bool {
        f.iter().any(|x| x.kind == kind)
    }

    const HTML: (&str, &str) = ("Content-Type", "text/html; charset=utf-8");

    #[test]
    fn every_kind_has_an_id_title_advice_and_severity() {
        let mut ids = HashSet::new();
        for k in FindingKind::ALL {
            let id = k.id();
            assert!(ids.insert(id), "{id} twice");
            assert!(
                id.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "{id}"
            );
            assert_eq!(FindingKind::from_id(id), Some(k));
            assert!(!k.title().is_empty() && !k.advice().is_empty(), "{id}");
            let (_, errors) = FlowQuery::parse(&format!("finding:{id}"));
            assert!(errors.is_empty(), "{id}: {errors:?}");
        }
        assert_eq!(ids.len(), FindingKind::ALL.len());
        let expect = [
            (FindingKind::CredentialsInUrl, Severity::Medium),
            (FindingKind::BasicAuth, Severity::Low),
            (FindingKind::JwtLongLived, Severity::Low),
            (FindingKind::SensitiveResponseCacheable, Severity::Low),
            (FindingKind::MissingHsts, Severity::Info),
            (FindingKind::HtmlMissingSecurityHeaders, Severity::Info),
            (FindingKind::OpenRedirectCandidate, Severity::Medium),
            (FindingKind::InternalIpDisclosure, Severity::Low),
            (FindingKind::BucketListing, Severity::Medium),
            (FindingKind::FirebaseOpenDatabase, Severity::High),
            (FindingKind::GraphqlFieldSuggestions, Severity::Low),
            (FindingKind::MixedContent, Severity::Low),
            (FindingKind::LocationSent, Severity::Info),
        ];
        for (k, s) in expect {
            assert_eq!(k.severity(), s, "{k:?}");
        }
    }

    #[test]
    fn credentials_in_url_never_keeps_the_value() {
        let d = flow(
            "https",
            "/login?user=jane&password=Hunt3rVALUE&pass=Zq8PASSVAL", // secret-scan:allow
            &[],
            &[],
        );
        let f = check(&d, "", "");
        for name in ["password", "pass"] {
            assert!(
                has(
                    &f,
                    FindingKind::CredentialsInUrl,
                    Side::Request,
                    Where::Query(name.into())
                ),
                "{name}: {f:?}"
            );
        }
        // Not also a token in the URL.
        assert!(
            !f.iter()
                .any(|x| x.kind == FindingKind::TokenInUrl
                    && x.at == Where::Query("password".into())),
            "{f:?}"
        );
        let dbg = format!("{f:?}");
        assert!(!dbg.contains("Hunt3rVALUE") && !dbg.contains("Zq8PASSVAL"));
        let md = findings_report(
            &snap_of(&[(&d, f)]),
            std::slice::from_ref(&d.summary),
            None,
            "1.0.0",
        );
        assert!(md.contains("Credentials in the URL"), "{md}");
        assert!(md.contains("query parameter `password`"), "{md}");
        assert!(
            !md.contains("Hunt3rVALUE") && !md.contains("Zq8PASSVAL"),
            "{md}"
        );
        // User info before the host, in the finding and the report.
        let d = with_host(
            flow("https", "/a", &[], &[]),
            "jane:S3cretUSERINFO@api.example.com", // secret-scan:allow
        );
        let f = check(&d, "", "");
        assert!(
            has(&f, FindingKind::CredentialsInUrl, Side::Request, Where::Url),
            "{f:?}"
        );
        let md = findings_report(
            &snap_of(&[(&d, f)]),
            std::slice::from_ref(&d.summary),
            None,
            "1.0.0",
        );
        assert!(
            !md.contains("S3cretUSERINFO") && !md.contains("jane"),
            "{md}"
        );
        // Dropped, as in a HAR export without credentials.
        assert!(md.contains("`https://api.example.com/a`"), "{md}");
    }

    #[test]
    fn credentials_in_url_needs_a_password_name_and_a_value() {
        for path in [
            "/login?password=&user=jane",
            "/login?passport=NL123&passenger=2",
            "/login?user=jane",
        ] {
            let f = check(&flow("https", path, &[], &[]), "", "");
            assert!(
                !has_kind(&f, FindingKind::CredentialsInUrl),
                "{path}: {f:?}"
            );
        }
        // Tokens stay Token in the URL.
        let d = flow("https", "/cb?access_token=zq9xv7", &[], &[]);
        let f = check(&d, "", "");
        assert!(has_kind(&f, FindingKind::TokenInUrl), "{f:?}");
        assert!(!has_kind(&f, FindingKind::CredentialsInUrl), "{f:?}");
    }

    #[test]
    fn basic_auth_is_low_and_keeps_nothing() {
        let d = https(&[("Authorization", "Basic amFuZTpodW50ZXIyVkFM")], &[]); // secret-scan:allow
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::BasicAuth,
                Side::Request,
                Where::Header("Authorization".into())
            ),
            "{f:?}"
        );
        assert!(!format!("{f:?}").contains("amFuZTpodW50ZXIyVkFM"));
        // Over plain HTTP it is reported too, next to Cleartext.
        let d = flow(
            "http",
            "/",
            &[("authorization", "basic amFuZTpodW50ZXIyVkFM")], // secret-scan:allow
            &[],
        );
        let f = check(&d, "", "");
        assert!(has_kind(&f, FindingKind::BasicAuth) && has_kind(&f, FindingKind::Cleartext));
    }

    #[test]
    fn basic_auth_needs_the_basic_scheme_with_credentials() {
        for value in [
            "Bearer abcdef0123456789abcdef", // secret-scan:allow
            "Basic ",
            "Basically",
            "Digest username=\"jane\"",
        ] {
            let d = https(&[("Authorization", value)], &[]);
            assert!(
                !has_kind(&check(&d, "", ""), FindingKind::BasicAuth),
                "{value}"
            );
        }
        // In a response it isn't a request's credentials.
        let d = https(&[], &[("Authorization", "Basic amFuZTpodW50ZXIy")]); // secret-scan:allow
        assert!(!has_kind(&check(&d, "", ""), FindingKind::BasicAuth));
    }

    const DAY: i64 = 86_400;

    fn jwt_flow(payload: &str, started: i64) -> FlowDetail {
        let t = jwt(r#"{"alg":"HS256"}"#, payload);
        let auth = format!("Bearer {t}");
        let mut d = https(&[("Authorization", auth.as_str())], &[]);
        d.summary.started = time::OffsetDateTime::from_unix_timestamp(started).unwrap();
        d
    }

    #[test]
    fn jwt_long_lived_by_iat_or_by_the_flow_time() {
        let iat = 1_700_000_000;
        let d = jwt_flow(
            &format!(r#"{{"sub":"1","iat":{iat},"exp":{}}}"#, iat + 90 * DAY),
            iat,
        );
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::JwtLongLived,
                Side::Request,
                Where::Header("Authorization".into())
            ),
            "{f:?}"
        );
        // No iat: from the flow's time.
        let d = jwt_flow(&format!(r#"{{"exp":{}}}"#, iat + 60 * DAY), iat);
        assert!(has_kind(&check(&d, "", ""), FindingKind::JwtLongLived));
        // In the request body too.
        let t = jwt(
            r#"{"alg":"RS256"}"#,
            &format!(r#"{{"iat":{iat},"exp":{}}}"#, iat + 31 * DAY),
        );
        let d = https(&[], &[]);
        let f = check(&d, &format!(r#"{{"id_token":"{t}"}}"#), "");
        assert!(
            has(&f, FindingKind::JwtLongLived, Side::Request, Where::Body),
            "{f:?}"
        );
    }

    #[test]
    fn jwt_long_lived_ignores_short_tokens_and_responses() {
        let iat = 1_700_000_000;
        for payload in [
            format!(r#"{{"iat":{iat},"exp":{}}}"#, iat + 3600),
            format!(r#"{{"iat":{iat},"exp":{}}}"#, iat + 30 * DAY),
            // An iat that isn't a number counts as none; the flow time is used.
            format!(r#"{{"iat":"x","exp":{}}}"#, iat + DAY),
            // No exp: JWT without expiry says it.
            format!(r#"{{"iat":{iat}}}"#),
            r#"{"exp":"never"}"#.to_owned(),
        ] {
            let d = jwt_flow(&payload, iat);
            let f = check(&d, "", "");
            assert!(!has_kind(&f, FindingKind::JwtLongLived), "{payload}: {f:?}");
        }
        // A long-lived token in a response is issued, not sent.
        let t = jwt(
            r#"{"alg":"HS256"}"#,
            &format!(r#"{{"iat":{iat},"exp":{}}}"#, iat + 365 * DAY),
        );
        let f = check(&https(&[], &[]), "", &format!(r#"{{"t":"{t}"}}"#));
        assert!(!has_kind(&f, FindingKind::JwtLongLived), "{f:?}");
    }

    #[test]
    fn sensitive_response_cacheable_without_no_store_or_private() {
        let d = get(https(&[("Authorization", "Bearer x")], &[]));
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::SensitiveResponseCacheable,
                Side::Response,
                Where::Missing("Cache-Control".into())
            ),
            "{f:?}"
        );
        let d = get(https(&[("Cookie", "theme=dark; sessionid=q1")], &[]));
        assert!(has_kind(
            &check(&d, "", ""),
            FindingKind::SensitiveResponseCacheable
        ));
        let d = get(https(
            &[],
            &[
                ("Set-Cookie", "sid=q1; Secure; HttpOnly"),
                ("Cache-Control", "public, max-age=3600"),
            ],
        ));
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::SensitiveResponseCacheable,
                Side::Response,
                Where::Header("Cache-Control".into())
            ),
            "{f:?}"
        );
    }

    #[test]
    fn sensitive_response_cacheable_is_quiet_when_not_stored() {
        let auth = [("Authorization", "Bearer x")];
        for cc in ["no-store", "private, max-age=60", "max-age=0, No-Store"] {
            let d = get(https(&auth, &[("Cache-Control", cc)]));
            assert!(
                !has_kind(&check(&d, "", ""), FindingKind::SensitiveResponseCacheable),
                "{cc}"
            );
        }
        // Nothing sensitive: no Authorization, no session cookie, no Set-Cookie.
        let d = get(https(&[("Cookie", "theme=dark")], &[]));
        assert!(!has_kind(
            &check(&d, "", ""),
            FindingKind::SensitiveResponseCacheable
        ));
        // Not GET, or not 2xx.
        let d = https(&auth, &[]);
        assert!(!has_kind(
            &check(&d, "", ""),
            FindingKind::SensitiveResponseCacheable
        ));
        for status in [204, 302, 404] {
            let d = with_status(get(https(&auth, &[])), status);
            assert!(
                !has_kind(&check(&d, "", ""), FindingKind::SensitiveResponseCacheable),
                "{status}"
            );
        }
    }

    #[test]
    fn missing_hsts_on_an_https_html_page() {
        let d = get(https(&[], &[HTML]));
        let f = check(&d, "", "<html></html>");
        assert!(
            has(
                &f,
                FindingKind::MissingHsts,
                Side::Response,
                Where::Missing("Strict-Transport-Security".into())
            ),
            "{f:?}"
        );
        let d = get(https(
            &[],
            &[HTML, ("Strict-Transport-Security", "max-age=31536000")],
        ));
        assert!(!has_kind(
            &check(&d, "", "<html></html>"),
            FindingKind::MissingHsts
        ));
    }

    #[test]
    fn missing_hsts_ignores_json_apis() {
        let d = get(https(&[], &[("Content-Type", "application/json")]));
        assert!(!has_kind(&check(&d, "", "{}"), FindingKind::MissingHsts));
        // Plain HTTP: Cleartext says it; HSTS isn't read there.
        let d = get(flow("http", "/", &[], &[HTML]));
        assert!(!has_kind(
            &check(&d, "", "<html>"),
            FindingKind::MissingHsts
        ));
        // An error page is no page of the site.
        let d = with_status(get(https(&[], &[HTML])), 503);
        assert!(!has_kind(
            &check(&d, "", "<html>"),
            FindingKind::MissingHsts
        ));
    }

    fn missing(f: &[Finding]) -> Vec<String> {
        f.iter()
            .filter(|x| x.kind == FindingKind::HtmlMissingSecurityHeaders)
            .filter_map(|x| match &x.at {
                Where::Missing(n) => Some(n.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn html_missing_security_headers_lists_what_is_missing() {
        let d = get(https(&[], &[HTML]));
        assert_eq!(
            missing(&check(&d, "", "<html>")),
            [
                "Content-Security-Policy",
                "X-Frame-Options or frame-ancestors"
            ]
        );
        // A CSP without frame-ancestors and no X-Frame-Options.
        let d = get(https(
            &[],
            &[HTML, ("Content-Security-Policy", "default-src 'self'")],
        ));
        assert_eq!(
            missing(&check(&d, "", "<html>")),
            ["X-Frame-Options or frame-ancestors"]
        );
        // X-Frame-Options but no CSP.
        let d = get(https(&[], &[HTML, ("X-Frame-Options", "DENY")]));
        assert_eq!(
            missing(&check(&d, "", "<html>")),
            ["Content-Security-Policy"]
        );
    }

    #[test]
    fn html_missing_security_headers_is_quiet_with_both_or_on_apis() {
        let d = get(https(
            &[],
            &[
                HTML,
                (
                    "Content-Security-Policy",
                    "default-src 'self'; Frame-Ancestors 'none'",
                ),
            ],
        ));
        assert!(missing(&check(&d, "", "<html>")).is_empty());
        let d = get(https(&[], &[("Content-Type", "application/json")]));
        assert!(!has_kind(
            &check(&d, "", "{}"),
            FindingKind::HtmlMissingSecurityHeaders
        ));
    }

    fn redirect(path: &str, location: &str) -> FlowDetail {
        with_status(
            get(flow("https", path, &[], &[("Location", location)])),
            302,
        )
    }

    #[test]
    fn open_redirect_candidate_when_the_target_came_from_the_query() {
        let d = redirect(
            "/login?next=https%3A%2F%2Fevil.example%2Fsteal&x=1",
            "https://evil.example/steal",
        );
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::OpenRedirectCandidate,
                Side::Response,
                Where::Query("next".into())
            ),
            "{f:?}"
        );
        // A bare host in the parameter counts too.
        let d = redirect("/go?to=Evil.Example", "//evil.example/x");
        assert!(has_kind(
            &check(&d, "", ""),
            FindingKind::OpenRedirectCandidate
        ));
    }

    #[test]
    fn open_redirect_needs_the_target_in_the_request() {
        for (path, location) in [
            // Another host, but not from the request.
            ("/login?next=%2Fhome", "https://evil.example/home"),
            // From the request, but the same host or site.
            (
                "/a?next=https://api.example.com/b",
                "https://api.example.com/b",
            ),
            (
                "/a?next=https://www.example.com/b",
                "https://www.example.com/b",
            ),
            // A relative Location.
            ("/a?next=/b", "/b"),
        ] {
            let d = redirect(path, location);
            assert!(
                !has_kind(&check(&d, "", ""), FindingKind::OpenRedirectCandidate),
                "{path} -> {location}"
            );
        }
        // Not a redirect.
        let d = with_status(
            get(flow(
                "https",
                "/a?next=https://evil.example/",
                &[],
                &[("Location", "https://evil.example/")],
            )),
            200,
        );
        assert!(!has_kind(
            &check(&d, "", ""),
            FindingKind::OpenRedirectCandidate
        ));
    }

    #[test]
    fn internal_ip_disclosure_in_headers_and_body() {
        let d = https(&[], &[("X-Backend", "10.12.3.4:8080")]);
        let f = check(&d, "", "");
        assert!(
            has(
                &f,
                FindingKind::InternalIpDisclosure,
                Side::Response,
                Where::Header("X-Backend".into())
            ),
            "{f:?}"
        );
        for body in [
            r#"{"node":"192.168.0.12"}"#,
            "upstream 172.20.1.1 failed",
            "meta at 169.254.169.254",
            "addr fd12:3456:789a::1 down",
        ] {
            let f = check(&https(&[], &[]), "", body);
            assert!(
                has(
                    &f,
                    FindingKind::InternalIpDisclosure,
                    Side::Response,
                    Where::Body
                ),
                "{body}: {f:?}"
            );
        }
    }

    #[test]
    fn internal_ip_ignores_requests_to_internal_hosts() {
        for host in ["10.0.2.2", "192.168.1.10", "[fd00::5]", "localhost"] {
            let d = with_host(https(&[], &[("X-Backend", "10.12.3.4")]), host);
            assert!(
                !has_kind(
                    &check(&d, "", "at 192.168.0.12"),
                    FindingKind::InternalIpDisclosure
                ),
                "{host}"
            );
        }
        // Lookalikes are no internal address.
        for body in [
            "10.1.2.300",
            "version 1.10.0.0.1",
            "build 10.0.0.1.5",
            "v10.0.0.1",
            "172.32.0.1 and 8.8.8.8 and 127.0.0.1",
            "192.168.1",
            "fe80::1 and 2001:db8::1",
            "colour #fc12: 30:00",
        ] {
            let f = check(&https(&[], &[]), "", body);
            assert!(
                !has_kind(&f, FindingKind::InternalIpDisclosure),
                "{body}: {f:?}"
            );
        }
        // Not in the request.
        let f = check(&https(&[], &[]), "ip=10.1.2.3", "");
        assert!(!has_kind(&f, FindingKind::InternalIpDisclosure));
    }

    #[test]
    fn bucket_listing_xml_is_medium() {
        let s3 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>b</Name></ListBucketResult>";
        let azure = "\u{feff}<?xml version=\"1.0\"?><EnumerationResults ContainerName=\"c\"><Blobs/></EnumerationResults>";
        for body in [s3, azure] {
            let f = check(&get(https(&[], &[])), "", body);
            assert!(
                has(&f, FindingKind::BucketListing, Side::Response, Where::Body),
                "{f:?}"
            );
        }
    }

    #[test]
    fn bucket_listing_needs_an_xml_document() {
        for body in [
            r#"{"doc":"<ListBucketResult> explained"}"#,
            "<html><p>&lt;ListBucketResult&gt;</p><pre><ListBucketResult</pre></html>",
        ] {
            let f = check(&get(https(&[], &[])), "", body);
            assert!(!has_kind(&f, FindingKind::BucketListing), "{body}: {f:?}");
        }
        // In the request it's the app's own text.
        let f = check(&https(&[], &[]), "<ListBucketResult>", "");
        assert!(!has_kind(&f, FindingKind::BucketListing));
    }

    fn firebase(path: &str, req: &[(&str, &str)]) -> FlowDetail {
        with_host(
            get(flow("https", path, req, &[])),
            "demo-default-rtdb.firebaseio.com",
        )
    }

    #[test]
    fn firebase_open_database_is_high() {
        let d = firebase("/users.json?print=pretty", &[]);
        let f = check(&d, "", r#"{"u1":{"name":"Jane"}}"#);
        assert!(
            has(
                &f,
                FindingKind::FirebaseOpenDatabase,
                Side::Response,
                Where::Body
            ),
            "{f:?}"
        );
        assert_eq!(f[0].severity(), Severity::High);
        let d = with_host(
            firebase("/.json", &[]),
            "demo-default-rtdb.europe-west1.firebasedatabase.app",
        );
        assert!(has_kind(
            &check(&d, "", "[1,2]"),
            FindingKind::FirebaseOpenDatabase
        ));
    }

    #[test]
    fn firebase_with_auth_param_is_quiet() {
        let data = r#"{"u1":{"name":"Jane"}}"#;
        let cases = [
            (firebase("/users.json?auth=eyJabc", &[]), data),
            (firebase("/users.json?access_token=ya29", &[]), data),
            (
                firebase("/users.json", &[("Authorization", "Bearer ya29")]),
                data,
            ),
            (firebase("/users.json", &[]), " null "),
            (
                firebase("/users.json", &[]),
                r#"{ "error" : "Permission denied" }"#,
            ),
            (firebase("/users", &[]), data),
            (with_status(firebase("/users.json", &[]), 401), data),
            (
                with_host(firebase("/users.json", &[]), "firebaseio.com.evil.example"),
                data,
            ),
        ];
        for (d, body) in &cases {
            assert!(
                !has_kind(&check(d, "", body), FindingKind::FirebaseOpenDatabase),
                "{} {}",
                d.summary.host,
                d.summary.path
            );
        }
    }

    const SUGGESTION: &str = r#"{"errors":[{"message":"Cannot query field \"usr\" on type \"Query\". Did you mean \"user\"?"}]}"#;

    #[test]
    fn graphql_field_suggestions_are_low() {
        let d = flow("https", "/graphql", &[], &[]);
        let f = check(&d, r#"{"query":"{ usr { id } }"}"#, SUGGESTION);
        assert!(
            has(
                &f,
                FindingKind::GraphqlFieldSuggestions,
                Side::Response,
                Where::Body
            ),
            "{f:?}"
        );
        // Another path, but a GraphQL query in the body.
        let d = flow("https", "/api", &[], &[]);
        assert!(has_kind(
            &check(&d, r#"{"query":"{ usr }"}"#, SUGGESTION),
            FindingKind::GraphqlFieldSuggestions
        ));
    }

    #[test]
    fn graphql_field_suggestions_need_graphql_and_an_error() {
        // A REST API's own spelling help.
        let d = flow("https", "/v1/search", &[], &[]);
        assert!(!has_kind(
            &check(&d, r#"{"q":"usr"}"#, SUGGESTION),
            FindingKind::GraphqlFieldSuggestions
        ));
        // GraphQL, but no suggestion.
        let d = flow("https", "/graphql", &[], &[]);
        assert!(!has_kind(
            &check(
                &d,
                "{}",
                r#"{"errors":[{"message":"Cannot query field \"usr\""}]}"#
            ),
            FindingKind::GraphqlFieldSuggestions
        ));
        // The words in data, not in an error.
        assert!(!has_kind(
            &check(&d, "{}", r#"{"data":{"tip":"Did you mean \"x\"?"}}"#),
            FindingKind::GraphqlFieldSuggestions
        ));
    }

    #[test]
    fn mixed_content_on_an_https_page() {
        for body in [
            r#"<html><script src="http://cdn.example/a.js"></script>"#,
            "<IFRAME width=1 SRC='http://ads.example/'>",
            "<img alt=x src=http://img.example/a.png>",
            r#"<link href="http://cdn.example/a.css" rel="stylesheet">"#,
        ] {
            let f = check(&get(https(&[], &[HTML])), "", body);
            assert!(
                has(&f, FindingKind::MixedContent, Side::Response, Where::Body),
                "{body}: {f:?}"
            );
        }
    }

    #[test]
    fn mixed_content_ignores_links_and_secure_sources() {
        for body in [
            r#"<a href="http://example.org/">a link</a>"#,
            r#"<link rel="canonical" href="http://example.org/">"#,
            r#"<img src="https://img.example/a.png" data-src="http://x/">"#,
            r#"<img src="/local.png">"#,
        ] {
            let f = check(&get(https(&[], &[HTML])), "", body);
            assert!(!has_kind(&f, FindingKind::MixedContent), "{body}: {f:?}");
        }
        // Plain HTTP or not HTML.
        let body = r#"<script src="http://cdn.example/a.js"></script>"#;
        let d = get(flow("http", "/", &[], &[HTML]));
        assert!(!has_kind(&check(&d, "", body), FindingKind::MixedContent));
        let d = get(https(&[], &[("Content-Type", "application/json")]));
        assert!(!has_kind(&check(&d, "", body), FindingKind::MixedContent));
    }

    #[test]
    fn location_sent_names_the_fields_never_the_values() {
        let d = flow("https", "/v1/near?lat=52.37291&lng=4.89412&r=5", &[], &[]);
        let f = check(&d, "", "");
        for name in ["lat", "lng"] {
            assert!(
                has(
                    &f,
                    FindingKind::LocationSent,
                    Side::Request,
                    Where::Query(name.into())
                ),
                "{name}: {f:?}"
            );
        }
        assert!(!format!("{f:?}").contains("52.37291"));
        // A JSON body, nested.
        let d = flow(
            "https",
            "/v1/checkin",
            &[("Content-Type", "application/json")],
            &[],
        );
        let req = r#"{"user":1,"pos":{"Latitude":-33.86785,"longitude":"151.20732"}}"#;
        let f = check(&d, req, "");
        assert!(
            has(
                &f,
                FindingKind::LocationSent,
                Side::Request,
                Where::Field("Latitude".into())
            ) && has(
                &f,
                FindingKind::LocationSent,
                Side::Request,
                Where::Field("longitude".into())
            ),
            "{f:?}"
        );
        // A form body.
        let d = flow(
            "https",
            "/v1/checkin",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &[],
        );
        let f = check(&d, "latitude=59.3293&longitude=18.0686", "");
        assert!(
            has(
                &f,
                FindingKind::LocationSent,
                Side::Request,
                Where::Field("latitude".into())
            ),
            "{f:?}"
        );
        let md = findings_report(
            &snap_of(&[(&d, f)]),
            std::slice::from_ref(&d.summary),
            None,
            "1.0.0",
        );
        assert!(md.contains("request body field `latitude`"), "{md}");
        assert!(!md.contains("59.3293") && !md.contains("18.0686"), "{md}");
    }

    #[test]
    fn location_sent_needs_both_coordinates_in_range() {
        for path in [
            "/a?lat=52.37",
            "/a?lng=4.89",
            "/a?lat=95.1&lng=4.89",
            "/a?lat=52.37&lng=-180.5",
            "/a?lat=0&lng=0",
            "/a?lat=abc&lng=4.89",
            "/a?lat=NaN&lng=inf",
            "/a?latency=52.37&long_name=4.89",
        ] {
            let f = check(&flow("https", path, &[], &[]), "", "");
            assert!(!has_kind(&f, FindingKind::LocationSent), "{path}: {f:?}");
        }
        // The pair must be in one JSON object.
        let d = flow("https", "/a", &[("Content-Type", "application/json")], &[]);
        let req = r#"{"a":{"lat":52.37},"b":{"lng":4.89}}"#;
        assert!(!has_kind(&check(&d, req, ""), FindingKind::LocationSent));
        // In a response it's the server's data, not something sent.
        let d = flow("https", "/a", &[], &[("Content-Type", "application/json")]);
        assert!(!has_kind(
            &check(&d, "", r#"{"lat":52.37,"lng":4.89}"#),
            FindingKind::LocationSent
        ));
    }

    #[test]
    fn new_checks_are_linear_on_1_mib_bodies() {
        const MIB: usize = 1 << 20;
        let fill = |unit: &str| unit.repeat(MIB / unit.len());
        let bodies = [
            fill("<img "),
            fill("<img src=http://"),
            fill("<link rel=x "),
            fill("10.0.0."),
            fill("10.1.2.3 "),
            fill("fd00:"),
            fill("{\"lat\":"),
            fill("Did you mean "),
            fill("<ListBucketResult"),
            fill("åäö 日本 10.1.2.3 é"),
            fill("version=10.0.0."),
        ];
        let d = get(https(
            &[
                ("Authorization", "Basic amFuZTp4"), // secret-scan:allow
                ("Content-Type", "application/json"),
            ],
            &[HTML],
        ));
        let _ = check(&d, "warm", "up");
        for b in &bodies {
            let t0 = Instant::now();
            let _ = check(&d, b, b);
            let took = t0.elapsed();
            assert!(
                took < Duration::from_secs(1),
                "{took:?} for {:?}",
                b.get(..12)
            );
        }
    }

    #[test]
    fn jwt_times_in_milliseconds() {
        let iat = 1_700_000_000_i64;
        let ms = |t: i64| t * 1000;
        // An hour, in milliseconds: not long-lived.
        let d = jwt_flow(
            &format!(r#"{{"iat":{},"exp":{}}}"#, ms(iat), ms(iat + 3600)),
            iat,
        );
        assert!(!has_kind(&check(&d, "", ""), FindingKind::JwtLongLived));
        // Only exp in milliseconds, from the flow's time.
        let d = jwt_flow(&format!(r#"{{"exp":{}}}"#, ms(iat + DAY)), iat);
        assert!(!has_kind(&check(&d, "", ""), FindingKind::JwtLongLived));
        // Ninety days, in milliseconds: long-lived.
        let d = jwt_flow(
            &format!(r#"{{"iat":{},"exp":{}}}"#, ms(iat), ms(iat + 90 * DAY)),
            iat,
        );
        assert!(has_kind(&check(&d, "", ""), FindingKind::JwtLongLived));
    }

    #[test]
    fn open_redirect_skips_sign_in_return_addresses() {
        for (path, location) in [
            // OAuth: the server checks redirect_uri against the client's.
            (
                "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp.other.test%2Fcb&state=1",
                "https://app.other.test/cb?code=x",
            ),
            (
                "/authorize?response_type=code&redirect_uri=https://app.other.test/cb",
                "https://app.other.test/cb?code=x",
            ),
            // OIDC sign-out.
            (
                "/logout?id_token_hint=x&post_logout_redirect_uri=https://app.other.test/",
                "https://app.other.test/",
            ),
            // SAML relay state.
            (
                "/sso?SAMLResponse=x&RelayState=https%3A%2F%2Fapp.other.test%2Fhome",
                "https://app.other.test/home",
            ),
        ] {
            let f = check(&redirect(path, location), "", "");
            assert!(
                !has_kind(&f, FindingKind::OpenRedirectCandidate),
                "{path}: {f:?}"
            );
        }
        // The same names alone, or another parameter beside them, still count.
        for (path, location) in [
            (
                "/go?redirect_uri=https://evil.example/x",
                "https://evil.example/x",
            ),
            (
                "/authorize?client_id=app&next=https://evil.example/x",
                "https://evil.example/x",
            ),
            (
                "/sso?RelayState=https://evil.example/x",
                "https://evil.example/x",
            ),
        ] {
            let f = check(&redirect(path, location), "", "");
            assert!(
                has_kind(&f, FindingKind::OpenRedirectCandidate),
                "{path}: {f:?}"
            );
        }
    }

    #[test]
    fn bucket_listing_needs_an_unsigned_request() {
        let s3 = "<ListBucketResult><Name>b</Name></ListBucketResult>";
        let signed = |path: &str, req: &[(&str, &str)]| {
            let mut d = get(https(req, &[]));
            d.summary.path = path.into();
            check(&d, "", s3)
        };
        for (path, req) in [
            (
                "/b",
                &[(
                    "Authorization",
                    "AWS4-HMAC-SHA256 Credential=x/20261217/us-east-1/s3/aws4_request",
                )][..],
            ),
            (
                "/b?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=ab12",
                &[][..],
            ),
            ("/b?x-goog-signature=ab12", &[][..]),
            (
                "/c?restype=container&comp=list&sv=2024-01-01&sig=ab%2B12",
                &[][..],
            ),
        ] {
            let f = signed(path, req);
            assert!(!has_kind(&f, FindingKind::BucketListing), "{path}: {f:?}");
        }
        // An empty signature is none.
        let f = signed("/c?comp=list&sig=", &[]);
        assert!(has_kind(&f, FindingKind::BucketListing), "{f:?}");
    }

    #[test]
    fn internal_ip_skips_versions_and_the_emulator_network() {
        for body in [
            r#"{"version":"10.2.3.4"}"#,
            "ver: 10.1.1.1",
            "Build /10.1.1.1",
            "v=172.16.0.1",
            r#"{"version": "192.168.10.20"}"#,
            "device at 10.0.2.15, gateway 10.0.2.2",
        ] {
            let f = check(&https(&[], &[]), "", body);
            assert!(
                !has_kind(&f, FindingKind::InternalIpDisclosure),
                "{body}: {f:?}"
            );
        }
        // Other words, or a version word without a separator, still count.
        for body in [
            "conversion=10.1.1.1",
            "server=10.1.2.3",
            "version 10.1.2.3",
            "10.0.3.15",
            "åäö 10.1.2.3",
        ] {
            let f = check(&https(&[], &[]), "", body);
            assert!(
                has_kind(&f, FindingKind::InternalIpDisclosure),
                "{body}: {f:?}"
            );
        }
    }

    #[test]
    fn cacheable_only_for_a_session_cookie_being_set() {
        for cookie in ["theme=dark; Path=/", "_ga=GA1.2.3; Max-Age=3600"] {
            let d = get(https(&[], &[("Set-Cookie", cookie)]));
            let f = check(&d, "", "");
            assert!(
                !has_kind(&f, FindingKind::SensitiveResponseCacheable),
                "{cookie}: {f:?}"
            );
        }
        let d = get(https(&[], &[("Set-Cookie", "sessionid=abc; Secure")]));
        let f = check(&d, "", "");
        assert!(
            has_kind(&f, FindingKind::SensitiveResponseCacheable),
            "{f:?}"
        );
    }

    #[test]
    fn password_params_are_credentials_and_masked_by_value_only() {
        for name in ["pass", "Password", "client-secret", "pwd"] {
            let d = https_path(&format!("/login?{name}=hunter2"));
            let f = check(&d, "", "");
            assert!(has_kind(&f, FindingKind::CredentialsInUrl), "{name}: {f:?}");
            assert!(!has_kind(&f, FindingKind::TokenInUrl), "{name}: {f:?}");
        }
        // The report masks the value, never a path segment named like one.
        let d = https_path("/boarding/pass/42?pass=hunter2&page=1");
        assert_eq!(
            report_url(&d.summary),
            "https://api.example.com/boarding/pass/42?pass=[redacted]&page=1"
        );
        // Nor user info before the host.
        let mut d = https_path("/a");
        d.summary.host = "jane:pw@api.example.com".into();
        assert_eq!(report_url(&d.summary), "https://api.example.com/a");
    }

    fn https_path(path: &str) -> FlowDetail {
        let mut d = https(&[], &[]);
        d.summary.path = path.into();
        d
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

    /// Tags, and the flows that show a technology.
    struct WithTech(Tags, HashSet<FlowId>);

    impl FlowFacts for WithTech {
        fn findings(&self, id: FlowId) -> Option<&[FindingTag]> {
            self.0.findings(id)
        }
        fn technology(&self, id: FlowId) -> bool {
            self.1.contains(&id)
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
            tech: HashMap::new(),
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
        // finding:technology reads the technologies; is:finding never
        // counts them.
        let tech = WithTech(Tags(snap.tags()), HashSet::from([FlowId(2), FlowId(3)]));
        assert_eq!(hits("finding:technology", &tech), [2, 3]);
        assert_eq!(hits("is:finding", &tech), [1, 2]);
        assert_eq!(hits("-finding:technology", &tech), [1]);
        assert_eq!(hits("finding:technology", &tags), Vec::<u64>::new());
        let (_, errors) = FlowQuery::parse("finding:nope");
        assert_eq!(errors.len(), 1);
        assert!(errors[0].reason.contains("cleartext"), "{errors:?}");
        assert!(crate::FLOW_QUERY_KEYS.contains(&"finding"));
        assert!(crate::FLOW_IS_VALUES.contains(&"finding"));
    }

    /// A snapshot of `flows`, technologies in their own field as the
    /// worker keeps them.
    fn snap_of(flows: &[(&FlowDetail, Vec<Finding>)]) -> FindingsSnapshot {
        let split = |tech: bool| -> HashMap<FlowId, Vec<Finding>> {
            flows
                .iter()
                .map(|(d, f)| {
                    let f: Vec<Finding> = f
                        .iter()
                        .filter(|x| (x.kind == FindingKind::Technology) == tech)
                        .cloned()
                        .collect();
                    (d.summary.id, f)
                })
                .filter(|(_, f)| !f.is_empty())
                .collect()
        };
        FindingsSnapshot {
            epoch: 1,
            version: 1,
            by_flow: split(false),
            tech: split(true),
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
        let res = r#"{"k":"AKIAQWERTYUIOPASDFGH"}"#; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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
            "AKIAQWERTYUIOPASDFGH", // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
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
            None,
            dest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(path, dest);
        let md = std::fs::read_to_string(&dest).unwrap();
        assert!(md.starts_with("# Findings report"), "no filter line: {md}");
        assert!(md.contains("Server version revealed"), "{md}");
        assert!(md.contains("device `Phone`"), "{md}");
        // Another store shown: nothing is written.
        let other = dir.path().join("other.md");
        let err = crate::proxy::export_findings(
            Arc::clone(&rig.shown),
            snap,
            2,
            None,
            None,
            other.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, crate::TRAFFIC_CHANGED_SAVE);
        assert!(!other.exists());
        rig.findings.quit().await;
    }

    #[tokio::test]
    async fn report_export_follows_the_filter() {
        let rig = Rig::new();
        let a = leaky(&rig.store, "a.test");
        let b = leaky(&rig.store, "b.test");
        rig.start();
        let snap = rig.until(|s| settled(s, &[a, b])).await;
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("findings.md");
        crate::proxy::export_findings(
            Arc::clone(&rig.shown),
            Arc::clone(&snap),
            1,
            None,
            Some(("host:a.test `x`\u{1b}[31m".into(), vec![a])),
            dest.clone(),
        )
        .await
        .unwrap();
        let md = std::fs::read_to_string(&dest).unwrap();
        assert!(
            md.starts_with("Filter: `host:a.test 'x'"),
            "the first line names the filter: {md}"
        );
        assert!(!md.lines().next().unwrap().contains('\u{1b}'), "{md}");
        assert!(md.contains("a.test"), "{md}");
        assert!(
            !md.contains("b.test"),
            "the flows the filter hides stay out: {md}"
        );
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

    // ---- Technologies ----

    fn techs(f: &[Finding]) -> Vec<String> {
        f.iter().filter_map(Finding::detail).collect()
    }

    #[test]
    fn technology_names_category_version_and_evidence() {
        let d = https(
            &[],
            &[("Server", "nginx/1.25.3"), ("X-Powered-By", "PHP/8.2.1")],
        );
        let (f, tech) = check_flow_and_technologies(&d, &body(""), &body(""));
        assert_eq!(
            techs(&tech),
            [
                "nginx 1.25.3 · Web server · Server header",
                "PHP 8.2.1 · Language or framework · X-Powered-By header"
            ]
        );
        // The exposed version is also a Server version finding; the
        // technologies are never among the flow's findings.
        assert!(kinds(&f).contains(&FindingKind::ServerVersion));
        assert!(!kinds(&f).contains(&FindingKind::Technology));
        let t = &tech[0];
        assert_eq!(
            (t.rule, t.side, t.severity()),
            ("nginx", Side::Response, Severity::Info)
        );
        assert_eq!(where_words(t), "Server header");
        // A lookalike header is nothing.
        let d = https(&[], &[("X-Powered-By-Something", "Express")]);
        assert!(tech_of(&d, "", "").is_empty());
        // Other kinds have no detail.
        assert_eq!(
            finding(FindingKind::Cleartext, Side::Request, Where::Url).detail(),
            None
        );
    }

    /// Flow `id` to `host` of app `package`, as a summary.
    fn app_row(id: u64, host: &str, package: &str) -> FlowSummary {
        let mut s = flow("https", "/", &[], &[]).summary;
        s.id = FlowId(id);
        s.host = host.into();
        s.package = Some(package.into());
        s
    }

    #[test]
    fn technologies_kept_on_every_flow_and_deduped_per_app_and_host() {
        let nginx = || tech_of(&https(&[], &[("Server", "nginx/1.25.3")]), "", "");
        let rows = [
            app_row(1, "api.example.com", "com.a"),
            app_row(2, "API.example.com:443", "com.a"),
            app_row(3, "api.example.com", "com.b"),
        ];
        let snap = FindingsSnapshot {
            tech: rows.iter().map(|r| (r.id, nginx())).collect(),
            ..FindingsSnapshot::default()
        };
        let apps = |rows: &[FlowSummary]| -> Vec<(String, String)> {
            technology_rows(&snap, rows)
                .into_iter()
                .map(|r| (r.package, r.host))
                .collect()
        };
        // One row per app and host, though every flow keeps its own.
        assert_eq!(
            apps(&rows),
            [
                ("com.a".to_owned(), "api.example.com".to_owned()),
                ("com.b".to_owned(), "api.example.com".to_owned())
            ]
        );
        // A filter that hides the first flow still shows the host.
        assert_eq!(
            apps(&rows[1..2]),
            [("com.a".to_owned(), "api.example.com".to_owned())]
        );
        // They mark nothing: no tags, so no flag and no is:finding.
        assert!(snap.tags().is_empty());
    }

    #[test]
    fn technologies_per_flow_are_capped() {
        let d = https(
            &[("sentry-trace", "a-b-1")],
            &[
                ("Server", "nginx/1.25.3"),
                ("X-Powered-By", "PHP/8.2.1"),
                ("CF-RAY", "1"),
                ("x-amz-apigw-id", "a"),
                ("X-Generator", "Drupal 10"),
                ("x-nextjs-cache", "HIT"),
                ("x-amzn-RequestId", "a"),
                ("sb-project-ref", "a"),
                ("X-ShopId", "1"),
                ("X-Sucuri-ID", "1"),
            ],
        );
        assert_eq!(tech_of(&d, "", "").len(), MAX_PER_KIND);
    }

    #[tokio::test]
    async fn worker_keeps_technologies_apart_on_every_flow() {
        let rig = Rig::new();
        let a1 = leaky(&rig.store, "a.test");
        let a2 = leaky(&rig.store, "a.test");
        let b1 = leaky(&rig.store, "b.test");
        rig.start();
        let snap = rig.until(|s| settled(s, &[a1, a2, b1])).await;
        for id in [a1, a2, b1] {
            assert!(
                snap.tech[&id]
                    .iter()
                    .any(|f| f.kind == FindingKind::Technology),
                "{snap:?}"
            );
            assert!(
                !snap.by_flow[&id]
                    .iter()
                    .any(|f| f.kind == FindingKind::Technology),
                "{snap:?}"
            );
        }
        let rows: Vec<FlowSummary> = rig.store.summaries_since(0, 10).rows;
        let t = technology_rows(&snap, &rows);
        let hosts: Vec<(&str, &str, Option<&str>)> = t
            .iter()
            .map(|r| (r.host.as_str(), r.name, r.version.as_deref()))
            .collect();
        assert_eq!(
            hosts,
            [
                ("a.test", "nginx", Some("1.18.0")),
                ("b.test", "nginx", Some("1.18.0"))
            ]
        );
        rig.findings.quit().await;
    }

    #[test]
    fn report_lists_technologies_without_values() {
        let mut d = flow(
            "https",
            "/v1",
            &[("Cookie", "PHPSESSID=SESSVALUE42")], // secret-scan:allow
            &[("Server", "nginx/1.25.3")],
        );
        d.summary.package = Some("com.example.app".into());
        let found = all(&d, "", "");
        let md = findings_report(
            &snap_of(&[(&d, found)]),
            std::slice::from_ref(&d.summary),
            None,
            "1.0.0",
        );
        assert!(md.contains("## Technologies"), "{md}");
        assert!(
            md.contains("| `com.example.app` | `api.example.com` | nginx | `1.25.3` | Web server | Server header |"),
            "{md}"
        );
        assert!(
            md.contains("| PHP |  | Language or framework | PHPSESSID cookie |"),
            "{md}"
        );
        assert!(!md.contains("SESSVALUE42"), "{md}");
        // No per-flow section for them, and the summary doesn't count them.
        assert!(!md.contains("## Technology detected"), "{md}");
        assert!(!md.contains("| Technology detected |"), "{md}");
        // Technologies alone: no findings, and still the table.
        let mut d = flow("https", "/v1", &[], &[("Server", "nginx")]);
        d.summary.package = Some("com.example.app".into());
        let found = all(&d, "", "");
        let md = findings_report(
            &snap_of(&[(&d, found)]),
            std::slice::from_ref(&d.summary),
            None,
            "1.0.0",
        );
        assert!(md.contains("No findings."), "{md}");
        assert!(!md.contains("| Finding | Severity |"), "{md}");
        assert!(md.contains("## Technologies"), "{md}");
        assert!(md.contains("0 with findings"), "{md}");
    }
}
