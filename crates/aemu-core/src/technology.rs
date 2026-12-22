//! Passive technology fingerprints: which web servers, edges, frameworks,
//! backends, CMSs and app SDKs a completed flow shows, read from a data
//! table ([`TECH_SIGNATURES`]) of header, cookie, body, host and path
//! patterns. Nothing is sent.
//!
//! A [`TechHit`] names the technology, its category, a version when a
//! pattern captures one (only `[0-9A-Za-z._-]`, at most 32 characters) and
//! the evidence, a fixed text from the table: a header or cookie *name*,
//! never a value. Bodies are read only as far as the analysis read them,
//! at most [`TECH_BODY_LIMIT`] bytes; every regex has a size limit and
//! runs in linear time.

use aemu_proxy::{FlowDetail, Header, Side};
use regex::{Regex, RegexBuilder};
use std::sync::OnceLock;

/// The most of a response body the body markers read.
pub const TECH_BODY_LIMIT: usize = crate::analysis::ANALYSIS_BODY;
/// At most this many headers per side are read.
const MAX_HEADERS: usize = 256;
/// At most this many cookie names are read per header.
const MAX_COOKIES: usize = 256;
/// A captured version is cut to this many characters.
const MAX_VERSION: usize = 32;
/// Compiled-size limit per regex.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// What kind of technology it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TechCategory {
    WebServer,
    Edge,
    Framework,
    Backend,
    Cloud,
    Cms,
    Analytics,
}

impl TechCategory {
    /// The category in words.
    pub fn label(self) -> &'static str {
        match self {
            TechCategory::WebServer => "Web server",
            TechCategory::Edge => "CDN, WAF or edge",
            TechCategory::Framework => "Language or framework",
            TechCategory::Backend => "API or backend",
            TechCategory::Cloud => "Cloud provider",
            TechCategory::Cms => "CMS",
            TechCategory::Analytics => "Analytics/SDK",
        }
    }
}

/// Where a probe looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A response header named `key` (a final `*` matches a name prefix).
    ResHeader,
    /// A request header named `key`, likewise.
    ReqHeader,
    /// A cookie name (request `Cookie` or response `Set-Cookie`).
    Cookie,
    /// The response body, its first [`TECH_BODY_LIMIT`] bytes.
    Body,
    /// Likewise, but only when the response is `text/html` (page markers).
    Html,
    /// The request's host (lower case, without user info or port).
    Host,
    /// The request's path, without query or fragment.
    Path,
}

/// One test of a signature: `pattern` (a regex; empty matches anything)
/// on what `source` names. A first capture group is the version.
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    pub source: Source,
    /// The header name for [`Source::ResHeader`] and [`Source::ReqHeader`]
    /// (lower case); unused otherwise.
    pub key: &'static str,
    pub pattern: &'static str,
}

/// One way to recognise a technology: every probe must match. Several
/// signatures may name one technology (each with its own evidence).
#[derive(Debug, Clone, Copy)]
pub struct TechSignature {
    pub name: &'static str,
    pub category: TechCategory,
    pub probes: &'static [Probe],
    /// What showed it, in words: names only, never a value.
    pub evidence: &'static str,
}

/// A technology seen on a flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TechHit {
    pub name: &'static str,
    pub category: TechCategory,
    pub version: Option<String>,
    pub evidence: &'static str,
    /// The side the evidence is on.
    pub side: Side,
}

const fn res(key: &'static str, pattern: &'static str) -> Probe {
    Probe {
        source: Source::ResHeader,
        key,
        pattern,
    }
}

const fn req(key: &'static str, pattern: &'static str) -> Probe {
    Probe {
        source: Source::ReqHeader,
        key,
        pattern,
    }
}

const fn cookie(pattern: &'static str) -> Probe {
    Probe {
        source: Source::Cookie,
        key: "",
        pattern,
    }
}

const fn body(pattern: &'static str) -> Probe {
    Probe {
        source: Source::Body,
        key: "",
        pattern,
    }
}

const fn html(pattern: &'static str) -> Probe {
    Probe {
        source: Source::Html,
        key: "",
        pattern,
    }
}

const fn host(pattern: &'static str) -> Probe {
    Probe {
        source: Source::Host,
        key: "",
        pattern,
    }
}

const fn path(pattern: &'static str) -> Probe {
    Probe {
        source: Source::Path,
        key: "",
        pattern,
    }
}

const fn sig(
    name: &'static str,
    category: TechCategory,
    evidence: &'static str,
    probes: &'static [Probe],
) -> TechSignature {
    TechSignature {
        name,
        category,
        probes,
        evidence,
    }
}

use TechCategory::{Analytics, Backend, Cloud, Cms, Edge, Framework, WebServer};

/// The signatures, versioned ones first within a technology (the first
/// match per technology and flow is kept). Product names followed by
/// `/version`, a space, `(`, `;`, `,` or the end.
pub const TECH_SIGNATURES: &[TechSignature] = &[
    // Web servers.
    sig(
        "nginx",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^nginx(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "OpenResty",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^openresty(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "Apache httpd",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^apache(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "Microsoft IIS",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^microsoft-iis(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "LiteSpeed",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^litespeed(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "Caddy",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^caddy(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "Envoy",
        WebServer,
        "Server header",
        &[res("server", r"(?i)^envoy(?:[\s(;,]|$)")],
    ),
    sig(
        "Envoy",
        WebServer,
        "x-envoy-upstream-service-time header",
        &[res("x-envoy-upstream-service-time", "")],
    ),
    sig(
        "Apache Tomcat",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^apache-coyote(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "Jetty",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^jetty(?:\(([0-9][0-9A-Za-z._-]{0,31})\)|[\s(;,]|$)",
        )],
    ),
    sig(
        "Gunicorn",
        WebServer,
        "Server header",
        &[res(
            "server",
            r"(?i)^gunicorn(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "Uvicorn",
        WebServer,
        "Server header",
        &[res("server", r"(?i)^uvicorn(?:[\s(;,]|$)")],
    ),
    sig(
        "Kestrel",
        WebServer,
        "Server header",
        &[res("server", r"(?i)^kestrel(?:[\s(;,]|$)")],
    ),
    // CDN, WAF and edge.
    sig(
        "Cloudflare",
        Edge,
        "Server header",
        &[res("server", r"(?i)^cloudflare$")],
    ),
    sig("Cloudflare", Edge, "cf-ray header", &[res("cf-ray", "")]),
    sig(
        "Cloudflare",
        Edge,
        "__cf_bm cookie",
        &[cookie(r"^__cf_bm$")],
    ),
    sig(
        "Akamai",
        Edge,
        "Server header",
        &[res("server", r"(?i)^akamaighost")],
    ),
    sig(
        "Akamai",
        Edge,
        "akamai-grn header",
        &[res("akamai-grn", "")],
    ),
    sig(
        "Akamai",
        Edge,
        "x-akamai-transformed header",
        &[res("x-akamai-transformed", "")],
    ),
    sig(
        "Fastly",
        Edge,
        "x-fastly-request-id header",
        &[res("x-fastly-request-id", "")],
    ),
    sig(
        "Fastly",
        Edge,
        "X-Served-By header",
        &[res("x-served-by", r"^cache-[a-z0-9-]+-[A-Z]{3}\b")],
    ),
    sig(
        "Amazon CloudFront",
        Edge,
        "x-amz-cf-id header",
        &[res("x-amz-cf-id", "")],
    ),
    sig(
        "Amazon CloudFront",
        Edge,
        "Via header",
        &[res("via", r"(?i)\bcloudfront\b")],
    ),
    sig("Varnish", Edge, "X-Varnish header", &[res("x-varnish", "")]),
    sig(
        "Varnish",
        Edge,
        "Via header",
        &[res("via", r"(?i)\bvarnish\b")],
    ),
    sig(
        "AWS Elastic Load Balancing",
        Edge,
        "Server header",
        &[res(
            "server",
            r"(?i)^awselb(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "AWS Elastic Load Balancing",
        Edge,
        "AWSALB or AWSELB cookie",
        &[cookie(r"^AWS(?:ALB|ALBCORS|ALBTG|ALBTGCORS|ELB|ELBCORS)$")],
    ),
    sig(
        "Google Frontend",
        Edge,
        "Server header",
        &[res("server", r"(?i)^google frontend$")],
    ),
    sig(
        "Imperva Incapsula",
        Edge,
        "X-Iinfo header",
        &[res("x-iinfo", "")],
    ),
    sig(
        "Imperva Incapsula",
        Edge,
        "X-CDN header",
        &[res("x-cdn", r"(?i)^(?:imperva|incapsula)")],
    ),
    sig(
        "Imperva Incapsula",
        Edge,
        "incap_ses or visid_incap cookie",
        &[cookie(r"^(?:incap_ses_|visid_incap_)")],
    ),
    sig(
        "Sucuri",
        Edge,
        "x-sucuri-id header",
        &[res("x-sucuri-id", "")],
    ),
    sig(
        "Sucuri",
        Edge,
        "Server header",
        &[res("server", r"(?i)^sucuri")],
    ),
    // Languages and frameworks.
    sig(
        "PHP",
        Framework,
        "X-Powered-By header",
        &[res(
            "x-powered-by",
            r"(?i)^php(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "PHP",
        Framework,
        "PHPSESSID cookie",
        &[cookie(r"^PHPSESSID$")],
    ),
    sig(
        "ASP.NET",
        Framework,
        "X-AspNet-Version header",
        &[res("x-aspnet-version", r"^([0-9][0-9A-Za-z._-]{0,31})$")],
    ),
    sig(
        "ASP.NET",
        Framework,
        "X-Powered-By header",
        &[res("x-powered-by", r"(?i)^asp\.net$")],
    ),
    sig(
        "ASP.NET",
        Framework,
        "ASP.NET_SessionId cookie",
        &[cookie(r"^ASP\.NET_SessionId$")],
    ),
    sig(
        "ASP.NET MVC",
        Framework,
        "X-AspNetMvc-Version header",
        &[res("x-aspnetmvc-version", r"^([0-9][0-9A-Za-z._-]{0,31})$")],
    ),
    sig(
        "Express",
        Framework,
        "X-Powered-By header",
        &[res("x-powered-by", r"(?i)^express$")],
    ),
    sig(
        "Express",
        Framework,
        "connect.sid cookie",
        &[cookie(r"^connect\.sid$")],
    ),
    sig(
        "Next.js",
        Framework,
        "X-Powered-By header",
        &[res(
            "x-powered-by",
            r"(?i)^next\.js(?:\s+([0-9][0-9A-Za-z._-]{0,31}))?$",
        )],
    ),
    sig(
        "Next.js",
        Framework,
        "x-nextjs-* header",
        &[res("x-nextjs-*", "")],
    ),
    sig(
        "Next.js",
        Framework,
        "__NEXT_DATA__ page marker",
        &[html(r#"<script id="__NEXT_DATA__""#)],
    ),
    sig(
        "Nuxt",
        Framework,
        "X-Powered-By header",
        &[res("x-powered-by", r"(?i)^nuxt(?:[\s(;,]|$)")],
    ),
    sig(
        "Nuxt",
        Framework,
        "Nuxt page marker",
        &[html(r#"window\.__NUXT__\s*=|<div id="__nuxt">"#)],
    ),
    sig(
        "Django",
        Framework,
        "csrftoken and sessionid cookies",
        &[cookie(r"^csrftoken$"), cookie(r"^sessionid$")],
    ),
    sig(
        "Flask (Werkzeug)",
        Framework,
        "Server header",
        &[res(
            "server",
            r"(?i)^werkzeug(?:/([0-9][0-9A-Za-z._-]{0,31})|[\s(;,]|$)",
        )],
    ),
    sig(
        "Ruby on Rails",
        Framework,
        "_*_session cookie and X-Runtime header",
        &[
            cookie(r"^_[A-Za-z0-9-]+_session$"),
            res("x-runtime", r"^[0-9.]+$"),
        ],
    ),
    sig(
        "Laravel",
        Framework,
        "laravel_session cookie",
        &[cookie(r"^laravel_session$")],
    ),
    sig(
        "Laravel",
        Framework,
        "XSRF-TOKEN and *_session cookies",
        &[
            cookie(r"^XSRF-TOKEN$"),
            cookie(r"^[a-z0-9][a-z0-9_]*_session$"),
        ],
    ),
    sig(
        "Spring Boot",
        Framework,
        "Whitelabel error page",
        &[html(r"Whitelabel Error Page")],
    ),
    sig(
        "Java servlet container",
        Framework,
        "JSESSIONID cookie",
        &[cookie(r"^JSESSIONID$")],
    ),
    sig(
        "Play Framework",
        Framework,
        "PLAY_SESSION cookie",
        &[cookie(r"^PLAY_SESSION$")],
    ),
    sig(
        "Phoenix",
        Framework,
        "Phoenix LiveView page marker",
        &[html(r"data-phx-(?:main|session|static)")],
    ),
    sig(
        "FastAPI",
        Framework,
        "/docs page",
        &[
            path(r"^/docs/?$"),
            html(r"<title>[^<]{0,80}FastAPI[^<]{0,80}</title>"),
        ],
    ),
    sig(
        "FastAPI",
        Framework,
        "/openapi.json document",
        &[
            path(r"^/openapi\.json$"),
            body(r#""title"\s*:\s*"FastAPI""#),
        ],
    ),
    // APIs and backends.
    // Error codes many GraphQL servers share: no product named.
    sig(
        "GraphQL server",
        Backend,
        "GraphQL error code",
        &[body(
            r#""code"\s*:\s*"(?:GRAPHQL_VALIDATION_FAILED|GRAPHQL_PARSE_FAILED|PERSISTED_QUERY_NOT_FOUND|PERSISTED_QUERY_NOT_SUPPORTED)""#,
        )],
    ),
    sig(
        "Apollo Server",
        Backend,
        "Apollo landing page",
        &[html(
            r"embeddable-sandbox\.cdn\.apollographql\.com|apollo-server-landing-page",
        )],
    ),
    sig(
        "Apollo Client",
        Framework,
        "apollographql-client-name request header",
        &[req("apollographql-client-name", "")],
    ),
    sig(
        "Hasura",
        Backend,
        "x-hasura-* request header",
        &[req("x-hasura-*", "")],
    ),
    sig(
        "Hasura",
        Backend,
        "Hasura error shape",
        &[body(
            r#""extensions"\s*:\s*\{\s*"path"\s*:\s*"\$[^"]{0,200}"\s*,\s*"code"\s*:\s*"[a-z-]+""#,
        )],
    ),
    sig(
        "gRPC",
        Backend,
        "Content-Type header",
        &[res("content-type", r"(?i)^application/grpc")],
    ),
    sig(
        "gRPC",
        Backend,
        "Content-Type request header",
        &[req("content-type", r"(?i)^application/grpc")],
    ),
    sig(
        "Firebase",
        Backend,
        "host",
        &[host(
            r"(?:\.firebaseio\.com|\.firebasedatabase\.app)$|^(?:firestore|firebaseinstallations|firebaseremoteconfig|fcmregistrations)\.googleapis\.com$",
        )],
    ),
    sig("Supabase", Backend, "host", &[host(r"\.supabase\.co$")]),
    sig("Supabase", Backend, "sb-* header", &[res("sb-*", "")]),
    sig(
        "AWS API Gateway",
        Backend,
        "x-amz-apigw-id header",
        &[res("x-amz-apigw-id", "")],
    ),
    // Many AWS services send it, not only API Gateway.
    sig(
        "AWS",
        Cloud,
        "x-amzn-RequestId header",
        &[res("x-amzn-requestid", "")],
    ),
    sig(
        "Microsoft Azure",
        Cloud,
        "x-ms-* header",
        &[res("x-ms-*", "")],
    ),
    sig(
        "Google APIs",
        Backend,
        "Server header",
        &[res("server", r"^(?:ESF|GSE)$")],
    ),
    // CMS and other.
    sig(
        "WordPress",
        Cms,
        "/wp-json path",
        &[path(r"^/wp-json(?:/|$)")],
    ),
    sig(
        "WordPress",
        Cms,
        "Link header",
        &[res("link", r"(?i)/wp-json/")],
    ),
    sig(
        "WordPress",
        Cms,
        "wp-content page marker",
        &[html(r"/wp-(?:content|includes)/")],
    ),
    sig(
        "Drupal",
        Cms,
        "X-Generator header",
        &[res(
            "x-generator",
            r"(?i)^drupal(?:\s+([0-9][0-9A-Za-z._-]{0,31}))?",
        )],
    ),
    sig(
        "Drupal",
        Cms,
        "X-Drupal-Cache header",
        &[res("x-drupal-cache", "")],
    ),
    sig("Shopify", Cms, "host", &[host(r"\.myshopify\.com$")]),
    sig("Shopify", Cms, "X-ShopId header", &[res("x-shopid", "")]),
    sig(
        "Shopify",
        Cms,
        "x-shopify-* header",
        &[res("x-shopify-*", "")],
    ),
    sig(
        "Strapi",
        Cms,
        "X-Powered-By header",
        &[res("x-powered-by", r"(?i)^strapi(?:[\s(;,]|$)")],
    ),
    // Mobile backends and SDKs.
    sig(
        "Firebase Analytics",
        Analytics,
        "host",
        &[host(r"(?:^|\.)app-measurement\.com$")],
    ),
    sig(
        "Firebase Crashlytics",
        Analytics,
        "host",
        &[host(
            r"(?:^|\.)crashlytics\.com$|^(?:crashlyticsreports-pa|firebasecrashlyticssymbols)\.googleapis\.com$",
        )],
    ),
    sig(
        "Sentry",
        Analytics,
        "sentry-trace request header",
        &[req("sentry-trace", "")],
    ),
    sig("Sentry", Analytics, "host", &[host(r"(?:^|\.)sentry\.io$")]),
    sig(
        "Sentry",
        Analytics,
        "envelope path",
        &[path(r"^/api/[0-9]+/(?:envelope|store)/?$")],
    ),
    sig(
        "AppsFlyer",
        Analytics,
        "host",
        &[host(r"(?:^|\.)appsflyer(?:sdk)?\.com$")],
    ),
    sig(
        "Adjust",
        Analytics,
        "host",
        &[host(r"(?:^|\.)adjust\.(?:com|net\.in|world)$")],
    ),
    sig(
        "Branch",
        Analytics,
        "host",
        &[host(r"(?:^|\.)branch\.io$|\.app\.link$")],
    ),
    sig(
        "OneSignal",
        Analytics,
        "host",
        &[host(r"(?:^|\.)onesignal\.com$")],
    ),
    sig(
        "Amplitude",
        Analytics,
        "host",
        &[host(r"(?:^|\.)amplitude\.com$")],
    ),
    sig(
        "Mixpanel",
        Analytics,
        "host",
        &[host(r"(?:^|\.)mixpanel\.com$")],
    ),
    sig(
        "Segment",
        Analytics,
        "host",
        &[host(r"(?:^|\.)segment\.(?:io|com)$")],
    ),
];

/// The compiled patterns, one per probe of each signature (`None` for an
/// empty pattern). The patterns are constants covered by tests, so a
/// failure here is a bug.
#[allow(clippy::expect_used)]
fn compiled() -> &'static [Vec<Option<Regex>>] {
    static C: OnceLock<Vec<Vec<Option<Regex>>>> = OnceLock::new();
    C.get_or_init(|| {
        TECH_SIGNATURES
            .iter()
            .map(|s| {
                s.probes
                    .iter()
                    .map(|p| {
                        (!p.pattern.is_empty()).then(|| {
                            RegexBuilder::new(p.pattern)
                                .size_limit(REGEX_SIZE_LIMIT)
                                .dfa_size_limit(REGEX_SIZE_LIMIT)
                                .build()
                                .expect("technology pattern compiles")
                        })
                    })
                    .collect()
            })
            .collect()
    })
}

/// What a flow offers the probes, read once.
struct Facts<'a> {
    d: &'a FlowDetail,
    host: String,
    path: &'a str,
    /// Cookie names and the side each was seen on.
    cookies: Vec<(String, Side)>,
    body: Option<&'a str>,
    /// The response is `text/html` (page markers apply).
    html: bool,
}

/// The names of the cookies in the request's `Cookie` headers and the
/// response's `Set-Cookie` headers (never their values).
fn cookie_names(d: &FlowDetail) -> Vec<(String, Side)> {
    let mut names = Vec::new();
    let named = |h: &&Header, n: &str| h.name.eq_ignore_ascii_case(n);
    for h in d
        .req_headers
        .iter()
        .take(MAX_HEADERS)
        .filter(|h| named(h, "cookie"))
    {
        let text = String::from_utf8_lossy(&h.value);
        for pair in text.split(';').take(MAX_COOKIES) {
            if let Some((n, _)) = pair.split_once('=') {
                names.push((n.trim().to_owned(), Side::Request));
            }
        }
    }
    for h in d
        .res_headers
        .iter()
        .take(MAX_HEADERS)
        .filter(|h| named(h, "set-cookie"))
    {
        let text = String::from_utf8_lossy(&h.value);
        if let Some((n, _)) = text.split(';').next().and_then(|p| p.split_once('=')) {
            names.push((n.trim().to_owned(), Side::Response));
        }
    }
    names.retain(|(n, _)| !n.is_empty());
    names
}

/// At most `n` bytes of `text`, cut at a character boundary.
fn prefix(text: &str, n: usize) -> &str {
    let mut i = n.min(text.len());
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    text.get(..i).unwrap_or("")
}

/// Whether header name `name` is what `key` asks for (`x-ms-*`: a prefix).
fn header_named(name: &str, key: &str) -> bool {
    match key.strip_suffix('*') {
        Some(prefix) => name
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix)),
        None => name.eq_ignore_ascii_case(key),
    }
}

/// `Some(version)` when `re` (or no pattern) matches `text`; the version is
/// the first capture group, if any matched.
fn match_text(re: Option<&Regex>, text: &str) -> Option<Option<String>> {
    let Some(re) = re else {
        return Some(None);
    };
    let caps = re.captures(text)?;
    Some(caps.get(1).map(|m| m.as_str().to_owned()))
}

/// The first value `probe` matches: its version, and the side it is on.
fn probe(p: &Probe, re: Option<&Regex>, f: &Facts<'_>) -> Option<(Option<String>, Side)> {
    let on = |side: Side| move |v: Option<String>| (v, side);
    match p.source {
        Source::ResHeader | Source::ReqHeader => {
            let (headers, side) = if p.source == Source::ResHeader {
                (&f.d.res_headers, Side::Response)
            } else {
                (&f.d.req_headers, Side::Request)
            };
            headers
                .iter()
                .take(MAX_HEADERS)
                .filter(|h| header_named(&h.name, p.key))
                .find_map(|h| match_text(re, String::from_utf8_lossy(&h.value).trim()))
                .map(on(side))
        }
        Source::Cookie => f
            .cookies
            .iter()
            .find_map(|(n, side)| match_text(re, n).map(on(*side))),
        Source::Body => match_text(re, prefix(f.body?, TECH_BODY_LIMIT)).map(on(Side::Response)),
        Source::Html if f.html => {
            match_text(re, prefix(f.body?, TECH_BODY_LIMIT)).map(on(Side::Response))
        }
        Source::Html => None,
        Source::Host => match_text(re, &f.host).map(on(Side::Request)),
        Source::Path => match_text(re, f.path).map(on(Side::Request)),
    }
}

/// Whether the response's content type is `text/html`.
fn is_html(headers: &[Header]) -> bool {
    headers
        .iter()
        .take(MAX_HEADERS)
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .is_some_and(|h| {
            String::from_utf8_lossy(&h.value)
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("text/html")
        })
}

/// A version made plain: only `[0-9A-Za-z._-]`, at most [`MAX_VERSION`].
fn plain_version(v: &str) -> Option<String> {
    let v: String = v
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(MAX_VERSION)
        .collect();
    (!v.is_empty()).then_some(v)
}

/// The technologies flow `d` shows, once each (the first signature that
/// matches, in table order). `host` is the request's host as findings
/// read it (lower case, no user info or port); `res_body` the response
/// body as the analysis read it.
pub fn detect(d: &FlowDetail, host: &str, res_body: Option<&str>) -> Vec<TechHit> {
    let facts = Facts {
        d,
        host: host.to_ascii_lowercase(),
        path: d.summary.path.split(['?', '#']).next().unwrap_or(""),
        cookies: cookie_names(d),
        body: res_body,
        html: is_html(&d.res_headers),
    };
    let mut out: Vec<TechHit> = Vec::new();
    for (s, res) in TECH_SIGNATURES.iter().zip(compiled()) {
        if out.iter().any(|h| h.name == s.name) {
            continue;
        }
        let mut version = None;
        // Request unless some evidence was on the response.
        let mut side = Side::Request;
        let all = s.probes.iter().zip(res).all(|(p, re)| {
            probe(p, re.as_ref(), &facts).is_some_and(|(v, on)| {
                version = version.take().or(v);
                if on == Side::Response {
                    side = Side::Response;
                }
                true
            })
        });
        if !all {
            continue;
        }
        out.push(TechHit {
            name: s.name,
            category: s.category,
            version: version.as_deref().and_then(plain_version),
            evidence: s.evidence,
            side,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{
        BodyInfo, EditMark, FlowId, FlowState, FlowSummary, Origin, Protocol, Transport,
    };

    fn hs(list: &[(&str, &str)]) -> Vec<Header> {
        list.iter()
            .map(|(n, v)| Header {
                name: (*n).into(),
                value: v.as_bytes().to_vec(),
            })
            .collect()
    }

    fn flow(host: &str, path: &str, req: &[(&str, &str)], res: &[(&str, &str)]) -> FlowDetail {
        FlowDetail {
            summary: FlowSummary {
                id: FlowId(1),
                seq: 1,
                conn: 1,
                started: time::OffsetDateTime::UNIX_EPOCH,
                device: "Phone".into(),
                package: None,
                method: "GET".into(),
                scheme: "https".into(),
                host: host.into(),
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

    fn names(hits: &[TechHit]) -> Vec<&'static str> {
        hits.iter().map(|h| h.name).collect()
    }

    fn on_res(res: &[(&str, &str)]) -> Vec<TechHit> {
        detect(
            &flow("api.example.com", "/", &[], res),
            "api.example.com",
            None,
        )
    }

    #[test]
    fn every_pattern_compiles_and_every_name_has_one_category() {
        assert_eq!(compiled().len(), TECH_SIGNATURES.len());
        for s in TECH_SIGNATURES {
            assert!(!s.probes.is_empty() && !s.evidence.is_empty(), "{}", s.name);
            for t in TECH_SIGNATURES.iter().filter(|t| t.name == s.name) {
                assert_eq!(t.category, s.category, "{}", s.name);
            }
            for p in s.probes {
                if matches!(p.source, Source::ResHeader | Source::ReqHeader) {
                    assert_eq!(p.key, p.key.to_ascii_lowercase(), "{}", s.name);
                }
            }
        }
    }

    #[test]
    fn version_captured_from_server_header() {
        let hits = on_res(&[("Server", "nginx/1.25.3")]);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].name, "nginx");
        assert_eq!(hits[0].category, TechCategory::WebServer);
        assert_eq!(hits[0].version.as_deref(), Some("1.25.3"));
        assert_eq!(hits[0].evidence, "Server header");
        assert_eq!(hits[0].side, Side::Response);
        // No version, and versions of other servers.
        assert_eq!(on_res(&[("Server", "nginx")])[0].version, None);
        let hits = on_res(&[("Server", "Apache/2.4.58 (Ubuntu)")]);
        assert_eq!(
            (hits[0].name, hits[0].version.as_deref()),
            ("Apache httpd", Some("2.4.58"))
        );
        let hits = on_res(&[("Server", "Jetty(9.4.51.v20230217)")]);
        assert_eq!(hits[0].version.as_deref(), Some("9.4.51.v20230217"));
        let hits = on_res(&[("Server", "Apache-Coyote/1.1")]);
        assert_eq!(names(&hits), ["Apache Tomcat"]);
    }

    #[test]
    fn web_servers() {
        for (server, name) in [
            ("Microsoft-IIS/10.0", "Microsoft IIS"),
            ("LiteSpeed", "LiteSpeed"),
            ("Caddy", "Caddy"),
            ("envoy", "Envoy"),
            ("openresty/1.21.4.1", "OpenResty"),
            ("gunicorn", "Gunicorn"),
            ("uvicorn", "Uvicorn"),
            ("Kestrel", "Kestrel"),
        ] {
            assert_eq!(names(&on_res(&[("Server", server)])), [name], "{server}");
        }
    }

    #[test]
    fn edges_and_wafs() {
        let hits = on_res(&[("Server", "cloudflare"), ("CF-RAY", "8a1b2c3d4e5f-AMS")]);
        assert_eq!(names(&hits), ["Cloudflare"], "once per flow");
        assert_eq!(hits[0].category, TechCategory::Edge);
        for (h, v, name) in [
            ("x-amz-cf-id", "abc", "Amazon CloudFront"),
            ("Via", "1.1 varnish (Varnish/7.1)", "Varnish"),
            ("X-Served-By", "cache-ams21080-AMS", "Fastly"),
            ("Server", "AkamaiGHost", "Akamai"),
            ("Server", "Google Frontend", "Google Frontend"),
            ("X-Iinfo", "1-2-3", "Imperva Incapsula"),
            ("X-Sucuri-ID", "1", "Sucuri"),
        ] {
            assert_eq!(names(&on_res(&[(h, v)])), [name], "{h}");
        }
        let d = flow("a.test", "/", &[("Cookie", "AWSALB=abc; x=1")], &[]);
        assert_eq!(
            names(&detect(&d, "a.test", None)),
            ["AWS Elastic Load Balancing"]
        );
    }

    #[test]
    fn languages_and_frameworks() {
        for (h, v, name, version) in [
            ("X-Powered-By", "PHP/8.2.1", "PHP", Some("8.2.1")),
            (
                "X-AspNet-Version",
                "4.0.30319",
                "ASP.NET",
                Some("4.0.30319"),
            ),
            ("X-Powered-By", "Express", "Express", None),
            ("x-nextjs-cache", "HIT", "Next.js", None),
            (
                "Server",
                "Werkzeug/3.0.1 Python/3.12.1",
                "Flask (Werkzeug)",
                Some("3.0.1"),
            ),
        ] {
            let hits = on_res(&[(h, v)]);
            assert_eq!(names(&hits), [name], "{h}: {v}");
            assert_eq!(hits[0].version.as_deref(), version);
            assert_eq!(hits[0].category, TechCategory::Framework);
        }
        let cookies = [
            ("PHPSESSID=q1", "PHP"),
            ("JSESSIONID=q1", "Java servlet container"),
            ("laravel_session=q1", "Laravel"),
            ("csrftoken=a; sessionid=b", "Django"),
            ("connect.sid=s%3Aq1", "Express"),
            ("PLAY_SESSION=q1", "Play Framework"),
        ];
        for (c, name) in cookies {
            let d = flow("a.test", "/", &[("Cookie", c)], &[]);
            assert_eq!(names(&detect(&d, "a.test", None)), [name], "{c}");
        }
        // Rails needs both its session cookie and X-Runtime.
        let d = flow(
            "a.test",
            "/",
            &[],
            &[
                ("Set-Cookie", "_shop_session=q1; path=/"),
                ("X-Runtime", "0.0123"),
            ],
        );
        assert_eq!(names(&detect(&d, "a.test", None)), ["Ruby on Rails"]);
        let d = flow("a.test", "/", &[], &[("Set-Cookie", "_shop_session=q1")]);
        assert!(detect(&d, "a.test", None).is_empty());
        // Page markers, on HTML pages.
        let page = r#"<html><script id="__NEXT_DATA__" type="application/json">{}</script>"#;
        let d = flow("a.test", "/", &[], &[HTML]);
        assert_eq!(names(&detect(&d, "a.test", Some(page))), ["Next.js"]);
        let page = "<h1>Whitelabel Error Page</h1>";
        assert_eq!(names(&detect(&d, "a.test", Some(page))), ["Spring Boot"]);
        // FastAPI by its docs path and page.
        let d = flow("a.test", "/docs", &[], &[HTML]);
        let page = "<title>FastAPI - Swagger UI</title>";
        assert_eq!(names(&detect(&d, "a.test", Some(page))), ["FastAPI"]);
        let d = flow("a.test", "/other", &[], &[HTML]);
        assert!(detect(&d, "a.test", Some(page)).is_empty());
    }

    const HTML: (&str, &str) = ("Content-Type", "text/html; charset=utf-8");

    #[test]
    fn page_markers_need_an_html_page() {
        for (page, name) in [
            (r#"<link href="/wp-content/themes/a.css">"#, "WordPress"),
            (r#"<script id="__NEXT_DATA__">"#, "Next.js"),
            ("<h1>Whitelabel Error Page</h1>", "Spring Boot"),
            (r#"<div data-phx-main="x">"#, "Phoenix"),
        ] {
            let d = flow("a.test", "/", &[], &[HTML]);
            assert_eq!(names(&detect(&d, "a.test", Some(page))), [name], "{page}");
            // The same words in JSON, or with no content type, are nothing.
            for res in [&[("Content-Type", "application/json")][..], &[][..]] {
                let d = flow("a.test", "/", &[], res);
                assert!(detect(&d, "a.test", Some(page)).is_empty(), "{page}");
            }
        }
    }

    #[test]
    fn apis_and_backends() {
        let d = flow(
            "a.test",
            "/",
            &[],
            &[("content-type", "application/grpc+proto")],
        );
        assert_eq!(names(&detect(&d, "a.test", None)), ["gRPC"]);
        for (h, v, name) in [
            ("x-amz-apigw-id", "abc=", "AWS API Gateway"),
            ("sb-project-ref", "abc", "Supabase"),
            ("Server", "ESF", "Google APIs"),
        ] {
            let hits = on_res(&[(h, v)]);
            assert_eq!(names(&hits), [name], "{h}");
            assert_eq!(hits[0].category, TechCategory::Backend);
        }
        let hits = detect(
            &flow("demo-default-rtdb.firebaseio.com", "/a.json", &[], &[]),
            "demo-default-rtdb.firebaseio.com",
            None,
        );
        assert_eq!(names(&hits), ["Firebase"]);
        assert_eq!(hits[0].side, Side::Request);
        // A generic GraphQL error code names no product.
        let err =
            r#"{"errors":[{"message":"x","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}"#;
        let d = flow("a.test", "/graphql", &[], &[]);
        assert_eq!(names(&detect(&d, "a.test", Some(err))), ["GraphQL server"]);
        // Apollo by its own landing page, or its client by its header.
        let page = r#"<div id="embeddable-sandbox"></div><script src="https://embeddable-sandbox.cdn.apollographql.com/_latest/embeddable-sandbox.umd.production.min.js">"#;
        let d = flow("a.test", "/graphql", &[], &[HTML]);
        assert_eq!(names(&detect(&d, "a.test", Some(page))), ["Apollo Server"]);
        let d = flow(
            "a.test",
            "/graphql",
            &[("apollographql-client-name", "app")],
            &[],
        );
        assert_eq!(names(&detect(&d, "a.test", None)), ["Apollo Client"]);
        let d = flow("a.test", "/graphql", &[], &[]);
        let err = r#"{"errors":[{"extensions":{"path":"$.selectionSet.usr","code":"validation-failed"},"message":"x"}]}"#;
        assert_eq!(names(&detect(&d, "a.test", Some(err))), ["Hasura"]);
    }

    #[test]
    fn cloud_providers() {
        for (h, v, name) in [
            ("x-amzn-RequestId", "abc", "AWS"),
            ("x-ms-request-id", "abc", "Microsoft Azure"),
        ] {
            let hits = on_res(&[(h, v)]);
            assert_eq!(names(&hits), [name], "{h}");
            assert_eq!(hits[0].category, TechCategory::Cloud);
        }
        assert_eq!(TechCategory::Cloud.label(), "Cloud provider");
    }

    #[test]
    fn cms_and_other() {
        let d = flow("blog.test", "/wp-json/wp/v2/posts", &[], &[]);
        assert_eq!(names(&detect(&d, "blog.test", None)), ["WordPress"]);
        let hits = on_res(&[("X-Generator", "Drupal 10 (https://www.drupal.org)")]);
        assert_eq!(
            (hits[0].name, hits[0].version.as_deref()),
            ("Drupal", Some("10"))
        );
        assert_eq!(hits[0].category, TechCategory::Cms);
        assert_eq!(names(&on_res(&[("X-ShopId", "1")])), ["Shopify"]);
        assert_eq!(
            names(&on_res(&[("X-Powered-By", "Strapi <strapi.io>")])),
            ["Strapi"]
        );
    }

    #[test]
    fn mobile_sdks() {
        for (host, name) in [
            ("app-measurement.com", "Firebase Analytics"),
            ("settings.crashlytics.com", "Firebase Crashlytics"),
            ("o123.ingest.sentry.io", "Sentry"),
            ("launches.appsflyersdk.com", "AppsFlyer"),
            ("app.adjust.com", "Adjust"),
            ("api2.branch.io", "Branch"),
            ("api.onesignal.com", "OneSignal"),
            ("api2.amplitude.com", "Amplitude"),
            ("api-js.mixpanel.com", "Mixpanel"),
            ("api.segment.io", "Segment"),
        ] {
            let hits = detect(&flow(host, "/", &[], &[]), host, None);
            assert_eq!(names(&hits), [name], "{host}");
            assert_eq!(hits[0].category, TechCategory::Analytics);
        }
        let d = flow(
            "api.example.com",
            "/",
            &[("sentry-trace", "abc-def-1")],
            &[],
        );
        assert_eq!(names(&detect(&d, "api.example.com", None)), ["Sentry"]);
        // A lookalike host is not the SDK.
        let d = flow("notmixpanel.com.evil.test", "/", &[], &[]);
        assert!(detect(&d, "notmixpanel.com.evil.test", None).is_empty());
    }

    #[test]
    fn header_lookalikes_are_not_matched() {
        for (h, v) in [
            ("X-Powered-By-Something", "Express"),
            ("X-Server", "nginx/1.25.3"),
            ("Server", "nginxish/1.0"),
            ("Server", "my-apache-proxy"),
            ("X-Powered-By", "PHPUnit"),
            ("x-msedge-ref", "1"),
        ] {
            assert!(on_res(&[(h, v)]).is_empty(), "{h}: {v}");
        }
    }

    #[test]
    fn cookie_value_never_in_evidence() {
        let d = flow(
            "a.test",
            "/",
            &[(
                "Cookie",
                "PHPSESSID=SECRETVALUE123; JSESSIONID=OTHERVALUE456",
            )],
            &[("Set-Cookie", "__cf_bm=CFVALUE789; path=/")],
        );
        let hits = detect(&d, "a.test", None);
        assert_eq!(
            names(&hits),
            ["Cloudflare", "PHP", "Java servlet container"]
        );
        let dbg = format!("{hits:?}");
        for v in ["SECRETVALUE123", "OTHERVALUE456", "CFVALUE789"] {
            assert!(!dbg.contains(v), "{dbg}");
        }
        // Each from the side it was seen on.
        let side = |name: &str| hits.iter().find(|h| h.name == name).map(|h| h.side);
        assert_eq!(side("Cloudflare"), Some(Side::Response));
        assert_eq!(side("PHP"), Some(Side::Request));
        // A cookie whose value looks like a name doesn't count.
        let d = flow("a.test", "/", &[("Cookie", "theme=PHPSESSID")], &[]);
        assert!(detect(&d, "a.test", None).is_empty());
    }

    #[test]
    fn versions_are_plain_and_cut() {
        let long = format!("PHP/{}", "1".repeat(100));
        let hits = on_res(&[("X-Powered-By", long.as_str())]);
        assert_eq!(names(&hits), ["PHP"]);
        assert!(hits[0].version.as_ref().unwrap().len() <= MAX_VERSION);
        assert_eq!(plain_version("1.2\u{202e}<b>"), Some("1.2b".into()));
    }

    #[test]
    fn body_marker_respects_caps() {
        let d = flow("a.test", "/", &[], &[HTML]);
        let marker = r#"<script id="__NEXT_DATA__">"#;
        let near = format!("{}{marker}", "x".repeat(TECH_BODY_LIMIT - marker.len()));
        assert_eq!(names(&detect(&d, "a.test", Some(&near))), ["Next.js"]);
        let far = format!("{}{marker}", "x".repeat(TECH_BODY_LIMIT));
        assert!(detect(&d, "a.test", Some(&far)).is_empty());
        // A cut inside a character is no panic.
        let cut = format!("{}é{marker}", "x".repeat(TECH_BODY_LIMIT - 1));
        assert!(detect(&d, "a.test", Some(&cut)).is_empty());
        // Linear on hostile bodies.
        let hostile = [
            "<script id=\"__NEXT_DATA_",
            "\"extensions\":{\"path\":\"$",
            "data-phx-",
            "åäö 日本 ",
        ]
        .map(|u| u.repeat(TECH_BODY_LIMIT / u.len()));
        for b in &hostile {
            let t0 = std::time::Instant::now();
            let _ = detect(&d, "a.test", Some(b));
            assert!(t0.elapsed() < std::time::Duration::from_secs(1));
        }
    }
}
