//! The endpoint map: the flows grouped by app, host, path template and
//! method, with counts, statuses, errors and findings (design decision 22).
//!
//! A path segment that looks like an id (all digits, a UUID, hex of 16 or
//! more characters, or a token of 20 or more characters that mixes letters
//! and digits) becomes `{id}`; the query and matrix parameters are dropped, and a segment that may hold a secret becomes `{redacted}`. Names come from the
//! device and the network: they are made plain and cut when the map is
//! built, and exports write them as Markdown code spans only, so a hostile
//! host or path can't inject a link, an image or HTML. The map is built in
//! one pass over the rows (linear apart from the sorted maps).

use crate::findings::md_code;
use aemu_adb::sanitize_line;
use aemu_proxy::{FlowId, FlowState, FlowSummary};
use std::collections::{BTreeMap, BTreeSet};

/// Hosts kept at most in one map; the rest are counted ("N more").
pub const MAX_HOSTS: usize = 2_000;
/// Path templates kept at most in one map; the rest are counted.
pub const MAX_TEMPLATES: usize = 20_000;
/// Characters kept of an app name, a host, a method and a scheme.
const APP_CHARS: usize = 120;
const HOST_CHARS: usize = 255;
const METHOD_CHARS: usize = 16;
const SCHEME_CHARS: usize = 16;
/// Characters kept of a path template.
const TEMPLATE_CHARS: usize = 300;
/// What an id segment becomes.
pub const ID_SEGMENT: &str = "{id}";
/// What a segment that may hold a secret becomes.
pub const REDACTED_SEGMENT: &str = "{redacted}";

/// Whether `seg` looks like an id: all digits, a UUID, hex of 16 or more
/// characters, or a token of 20 or more characters mixing letters and
/// digits (letters, digits, `-` and `_` only).
pub fn is_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let bytes = seg.as_bytes();
    if bytes.iter().all(u8::is_ascii_digit) {
        return true;
    }
    if is_uuid(bytes) {
        return true;
    }
    if bytes.len() >= 16 && bytes.iter().all(u8::is_ascii_hexdigit) {
        return true;
    }
    bytes.len() >= 20
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && bytes.iter().any(u8::is_ascii_alphabetic)
        && bytes.iter().any(u8::is_ascii_digit)
}

/// `8-4-4-4-12` hex digits.
fn is_uuid(b: &[u8]) -> bool {
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Three base64url parts separated by dots (a JWT), or two when the first
/// starts `eyJ` (a token without its signature part).
fn is_jwt_shaped(seg: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    let parts: Vec<&str> = seg.split('.').collect();
    match parts.as_slice() {
        [a, b, c] => part(a) && part(b) && part(c),
        // An unsigned token has two parts; the header always starts `eyJ` (`{"`).
        [a, b] => a.starts_with("eyJ") && part(a) && part(b),
        _ => false,
    }
}

/// `path` without its query and fragment, matrix parameters (`;...`) and
/// anything that may hold a secret (`{redacted}`), each id segment as
/// `{id}`. An
/// empty path is `/`; a path that doesn't start with `/` gets one.
pub fn template_path(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    if path.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        out.push('/');
    }
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        // A percent-encoded `;` or `=` hides a matrix parameter or a
        // `name=value` from the checks below, so those are masked whole.
        let decoded = crate::findings::percent_decode(seg, false);
        let hidden = decoded != seg && decoded.contains([';', '=']);
        // Matrix parameters (`;jsessionid=...`) are dropped.
        let seg = seg.split(';').next().unwrap_or_default();
        if hidden {
            out.push_str(REDACTED_SEGMENT);
        } else if is_jwt_shaped(seg) {
            out.push_str(ID_SEGMENT);
        } else if seg.contains('=') || crate::secrets::has_secret(seg) {
            // Any `name=value` (which covers token parameters) or what the
            // secret rules flag, before the id rule can take it.
            out.push_str(REDACTED_SEGMENT);
        } else if is_id_segment(seg) {
            out.push_str(ID_SEGMENT);
        } else {
            out.push_str(seg);
        }
    }
    out
}

/// One method of a path template.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MethodNode {
    pub method: String,
    /// Flows.
    pub count: u32,
    /// Flows per response status.
    pub statuses: BTreeMap<u16, u32>,
    /// Flows that ended in an error (no response).
    pub errors: u32,
    /// Findings on these flows (the snapshot's count per flow, summed).
    pub findings: u32,
}

/// One path template of a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathNode {
    pub template: String,
    /// By method name.
    pub methods: Vec<MethodNode>,
}

/// One host of an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostNode {
    pub host: String,
    pub schemes: BTreeSet<String>,
    /// By template.
    pub paths: Vec<PathNode>,
    /// Templates left out by the cap.
    pub more_paths: usize,
}

/// One app (as inferred; `unknown` when not known).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppNode {
    pub package: String,
    /// By host name.
    pub hosts: Vec<HostNode>,
    /// Hosts left out by the cap.
    pub more_hosts: usize,
}

/// The map: apps by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EndpointMap {
    pub apps: Vec<AppNode>,
}

impl EndpointMap {
    /// Whether no flow is in it.
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }
}

/// `text` made plain and cut to `max` characters.
fn plain(text: &str, max: usize) -> String {
    let cut: String = text.chars().take(max + 1).collect();
    let mut out = sanitize_line(&cut, false);
    if out.chars().count() > max {
        out = out.chars().take(max).collect();
        out.push('…');
    }
    out
}

#[derive(Default)]
struct HostAcc {
    schemes: BTreeSet<String>,
    count: u64,
    paths: BTreeMap<String, BTreeMap<String, MethodNode>>,
}

/// The map of `rows`, `findings` giving the findings of a flow.
pub fn build_map(rows: &[FlowSummary], findings: &dyn Fn(FlowId) -> usize) -> EndpointMap {
    build_map_where(rows, &|_| true, findings)
}

/// The map of the `rows` that `keep` accepts.
pub fn build_map_where(
    rows: &[FlowSummary],
    keep: &dyn Fn(&FlowSummary) -> bool,
    findings: &dyn Fn(FlowId) -> usize,
) -> EndpointMap {
    build_capped(rows, keep, findings, MAX_HOSTS, MAX_TEMPLATES)
}

fn build_capped(
    rows: &[FlowSummary],
    keep: &dyn Fn(&FlowSummary) -> bool,
    findings: &dyn Fn(FlowId) -> usize,
    max_hosts: usize,
    max_templates: usize,
) -> EndpointMap {
    let mut acc: BTreeMap<String, BTreeMap<String, HostAcc>> = BTreeMap::new();
    for r in rows.iter().filter(|r| keep(r)) {
        let app = acc.entry(plain(r.package_label(), APP_CHARS)).or_default();
        let host = app.entry(plain(&r.host, HOST_CHARS)).or_default();
        host.count += 1;
        let scheme = plain(&r.scheme, SCHEME_CHARS);
        if !scheme.is_empty() {
            host.schemes.insert(scheme);
        }
        let methods = host
            .paths
            .entry(plain(&template_path(&r.path), TEMPLATE_CHARS))
            .or_default();
        let node = methods
            .entry(plain(&r.method, METHOD_CHARS))
            .or_insert_with_key(|m| MethodNode {
                method: m.clone(),
                ..MethodNode::default()
            });
        node.count = node.count.saturating_add(1);
        if let Some(s) = r.status {
            let n = node.statuses.entry(s).or_insert(0);
            *n = n.saturating_add(1);
        }
        if matches!(r.state, FlowState::Error(_) | FlowState::TlsRejected) {
            node.errors = node.errors.saturating_add(1);
        }
        let found = u32::try_from(findings(r.id)).unwrap_or(u32::MAX);
        node.findings = node.findings.saturating_add(found);
    }
    // Sorted vectors, to rank and cap by index.
    let apps: Vec<(String, Vec<(String, HostAcc)>)> = acc
        .into_iter()
        .map(|(a, hosts)| (a, hosts.into_iter().collect()))
        .collect();
    // Hosts: the busiest are kept.
    let mut ranked: Vec<(u64, usize, usize)> = apps
        .iter()
        .enumerate()
        .flat_map(|(ai, (_, hosts))| {
            hosts
                .iter()
                .enumerate()
                .map(move |(hi, (_, h))| (h.count, ai, hi))
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    let mut kept_host: Vec<Vec<bool>> = apps.iter().map(|(_, h)| vec![false; h.len()]).collect();
    for &(_, ai, hi) in ranked.iter().take(max_hosts) {
        if let Some(k) = kept_host.get_mut(ai).and_then(|v| v.get_mut(hi)) {
            *k = true;
        }
    }
    // Templates of the kept hosts: the busiest are kept.
    let mut ranked: Vec<(u64, usize, usize, usize)> = Vec::new();
    for (ai, (_, hosts)) in apps.iter().enumerate() {
        for (hi, (_, h)) in hosts.iter().enumerate() {
            if kept_host[ai][hi] {
                for (pi, m) in h.paths.values().enumerate() {
                    let count = m.values().map(|n| u64::from(n.count)).sum();
                    ranked.push((count, ai, hi, pi));
                }
            }
        }
    }
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(a.1.cmp(&b.1))
            .then(a.2.cmp(&b.2))
            .then(a.3.cmp(&b.3))
    });
    let kept_path: BTreeSet<(usize, usize, usize)> = ranked
        .iter()
        .take(max_templates)
        .map(|&(_, ai, hi, pi)| (ai, hi, pi))
        .collect();
    let mut out = Vec::with_capacity(apps.len());
    for (ai, (package, hosts)) in apps.into_iter().enumerate() {
        let total_hosts = hosts.len();
        let mut nodes = Vec::new();
        for (hi, (host, h)) in hosts.into_iter().enumerate() {
            if !kept_host[ai][hi] {
                continue;
            }
            let total = h.paths.len();
            let paths: Vec<PathNode> = h
                .paths
                .into_iter()
                .enumerate()
                .filter(|(pi, _)| kept_path.contains(&(ai, hi, *pi)))
                .map(|(_, (template, methods))| PathNode {
                    template,
                    methods: methods.into_values().collect(),
                })
                .collect();
            nodes.push(HostNode {
                host,
                schemes: h.schemes,
                more_paths: total - paths.len(),
                paths,
            });
        }
        out.push(AppNode {
            package,
            more_hosts: total_hosts - nodes.len(),
            hosts: nodes,
        });
    }
    EndpointMap { apps: out }
}

fn flows_word(n: u32) -> String {
    format!("{n} {}", if n == 1 { "flow" } else { "flows" })
}

/// A method's numbers in words: "12 flows, 200 x10, 404 x2, 1 error,
/// 3 findings".
pub fn method_facts(m: &MethodNode) -> String {
    let mut parts = vec![flows_word(m.count)];
    for (status, n) in &m.statuses {
        parts.push(format!("{status} x{n}"));
    }
    if m.errors > 0 {
        parts.push(format!(
            "{} {}",
            m.errors,
            if m.errors == 1 { "error" } else { "errors" }
        ));
    }
    if m.findings > 0 {
        parts.push(format!(
            "{} {}",
            m.findings,
            if m.findings == 1 {
                "finding"
            } else {
                "findings"
            }
        ));
    }
    parts.join(", ")
}

/// The map as a plain indented list (for the clipboard): app, host,
/// then `METHOD template` with its numbers. Names are already plain.
pub fn map_list(map: &EndpointMap) -> String {
    let mut out = String::new();
    for app in &map.apps {
        out.push_str(&app.package);
        out.push('\n');
        for host in &app.hosts {
            out.push_str("  ");
            out.push_str(&host.host);
            if !host.schemes.is_empty() {
                let schemes: Vec<&str> = host.schemes.iter().map(String::as_str).collect();
                out.push_str(&format!(" ({})", schemes.join(", ")));
            }
            out.push('\n');
            for path in &host.paths {
                for m in &path.methods {
                    out.push_str(&format!(
                        "    {} {}  {}\n",
                        m.method,
                        path.template,
                        method_facts(m)
                    ));
                }
            }
            if host.more_paths > 0 {
                out.push_str(&format!("    {} more not shown\n", host.more_paths));
            }
        }
        if app.more_hosts > 0 {
            out.push_str(&format!("  {} more hosts not shown\n", app.more_hosts));
        }
    }
    out
}

/// The map as Markdown: a heading per app, a sub-heading per host and one
/// bullet per template and method. Every name is a code span.
pub fn map_markdown(map: &EndpointMap) -> String {
    let mut out = String::from("# Endpoint map\n");
    if map.is_empty() {
        out.push_str("\nNo traffic recorded.\n");
        return out;
    }
    for app in &map.apps {
        out.push_str(&format!("\n## {}\n", md_code(&app.package, APP_CHARS + 1)));
        for host in &app.hosts {
            let schemes: Vec<&str> = host.schemes.iter().map(String::as_str).collect();
            out.push_str(&format!("\n### {}", md_code(&host.host, HOST_CHARS + 1)));
            if !schemes.is_empty() {
                out.push_str(&format!(" ({})", md_code(&schemes.join(", "), 64)));
            }
            out.push_str("\n\n");
            for path in &host.paths {
                for m in &path.methods {
                    out.push_str(&format!(
                        "- {} {}: {}\n",
                        md_code(&m.method, METHOD_CHARS + 1),
                        md_code(&path.template, TEMPLATE_CHARS + 1),
                        method_facts(m)
                    ));
                }
            }
            if host.more_paths > 0 {
                out.push_str(&format!("- {} more not shown\n", host.more_paths));
            }
        }
        if app.more_hosts > 0 {
            out.push_str(&format!("\n{} more hosts not shown\n", app.more_hosts));
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{EditMark, Origin, Protocol, Transport};

    fn row(id: u64, package: Option<&str>, method: &str, host: &str, path: &str) -> FlowSummary {
        FlowSummary {
            id: FlowId(id),
            seq: id,
            conn: 1,
            started: time::OffsetDateTime::UNIX_EPOCH,
            device: "Phone".into(),
            package: package.map(str::to_owned),
            method: method.into(),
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
            ws_messages: 0,
        }
    }

    fn none(_: FlowId) -> usize {
        0
    }

    #[test]
    fn digits_uuid_hex_and_tokens_fold_to_id() {
        for seg in [
            "12345",
            "0",
            "123e4567-e89b-12d3-a456-426614174000",
            "0123456789abcdef",
            "DEADBEEFdeadbeef00",
            "a1b2c3d4e5f6g7h8i9j0",
            "abc_DEF-123_ghi-456x7",
        ] {
            assert!(is_id_segment(seg), "{seg}");
        }
        assert_eq!(
            template_path("/users/42/orders/123e4567-e89b-12d3-a456-426614174000"),
            "/users/{id}/orders/{id}"
        );
    }

    #[test]
    fn words_and_versions_stay() {
        for seg in [
            "v1",
            "users",
            "2024-report",
            "",
            "0123456789abcde",
            "abcdefghijklmnopqrstuvwxyz",
            "12345678901234567890x!",
            "api.v2.json",
        ] {
            assert!(!is_id_segment(seg), "{seg}");
        }
        assert_eq!(
            template_path("/v1/users/2024-report"),
            "/v1/users/2024-report"
        );
        assert_eq!(template_path(""), "/");
        assert_eq!(template_path("*"), "/*");
        assert_eq!(template_path("/"), "/");
    }

    #[test]
    fn query_is_dropped_from_templates() {
        assert_eq!(template_path("/a/b?x=1&y=2"), "/a/b");
        assert_eq!(template_path("/a/7?token=abc#frag"), "/a/{id}");
        assert_eq!(template_path("/?q=1"), "/");
    }

    #[test]
    fn map_groups_app_host_template_method() {
        let rows = vec![
            row(1, Some("com.b"), "GET", "api.test", "/users/1"),
            row(2, Some("com.b"), "GET", "api.test", "/users/2?x=1"),
            row(3, Some("com.b"), "POST", "api.test", "/users/3"),
            row(4, Some("com.b"), "GET", "cdn.test", "/logo.png"),
            row(5, Some("com.a"), "GET", "api.test", "/users/9"),
            row(6, None, "GET", "api.test", "/"),
        ];
        let map = build_map(&rows, &none);
        let names: Vec<&str> = map.apps.iter().map(|a| a.package.as_str()).collect();
        assert_eq!(names, ["com.a", "com.b", "unknown"]);
        let b = &map.apps[1];
        assert_eq!(b.hosts.len(), 2);
        let api = &b.hosts[0];
        assert_eq!(api.host, "api.test");
        assert_eq!(api.schemes.iter().collect::<Vec<_>>(), ["https"]);
        assert_eq!(api.paths.len(), 1);
        assert_eq!(api.paths[0].template, "/users/{id}");
        let methods: Vec<(&str, u32)> = api.paths[0]
            .methods
            .iter()
            .map(|m| (m.method.as_str(), m.count))
            .collect();
        assert_eq!(methods, [("GET", 2), ("POST", 1)]);
        assert_eq!(b.hosts[1].host, "cdn.test");
        assert!(!map.is_empty());
        assert!(build_map(&[], &none).is_empty());
        // The scope filter leaves rows out.
        let only_a = build_map_where(&rows, &|r| r.package.as_deref() == Some("com.a"), &none);
        assert_eq!(only_a.apps.len(), 1);
    }

    #[test]
    fn statuses_and_errors_are_counted() {
        let mut rows = vec![
            row(1, Some("com.a"), "GET", "h.test", "/x/1"),
            row(2, Some("com.a"), "GET", "h.test", "/x/2"),
            row(3, Some("com.a"), "GET", "h.test", "/x/3"),
            row(4, Some("com.a"), "GET", "h.test", "/x/4"),
        ];
        rows[1].status = Some(404);
        rows[2].status = None;
        rows[2].state = FlowState::Error("reset".into());
        rows[3].status = None;
        rows[3].state = FlowState::TlsRejected;
        let find = |id: FlowId| {
            if id == FlowId(1) {
                3
            } else {
                usize::from(id == FlowId(2))
            }
        };
        let map = build_map(&rows, &find);
        let m = &map.apps[0].hosts[0].paths[0].methods[0];
        assert_eq!(m.count, 4);
        assert_eq!(m.statuses, BTreeMap::from([(200, 1), (404, 1)]));
        assert_eq!(m.errors, 2);
        assert_eq!(m.findings, 4);
        assert_eq!(
            method_facts(m),
            "4 flows, 200 x1, 404 x1, 2 errors, 4 findings"
        );
    }

    #[test]
    fn caps_count_what_is_left_out() {
        // 5 hosts (the busiest two kept); then 15 templates (3 kept).
        let mut rows = Vec::new();
        let mut id = 0;
        for (host, n) in [
            ("a.test", 5),
            ("b.test", 4),
            ("c.test", 3),
            ("d.test", 2),
            ("e.test", 1),
        ] {
            for i in 0..n {
                id += 1;
                rows.push(row(id, Some("com.a"), "GET", host, &format!("/p{i}")));
            }
        }
        let map = build_capped(&rows, &|_| true, &none, 2, 100);
        let app = &map.apps[0];
        let hosts: Vec<&str> = app.hosts.iter().map(|h| h.host.as_str()).collect();
        assert_eq!(hosts, ["a.test", "b.test"]);
        assert_eq!(app.more_hosts, 3);
        let map = build_capped(&rows, &|_| true, &none, 10, 3);
        let kept: usize = map.apps[0].hosts.iter().map(|h| h.paths.len()).sum();
        let left: usize = map.apps[0].hosts.iter().map(|h| h.more_paths).sum();
        assert_eq!((kept, left), (3, 12));
        // The note is in both exports.
        let md = map_markdown(&map);
        assert!(md.contains("more not shown"), "{md}");
        assert!(map_list(&map).contains("more not shown"));
        // The real caps are the decision's.
        assert_eq!((MAX_HOSTS, MAX_TEMPLATES), (2000, 20000));
    }

    #[test]
    fn markdown_and_list_are_stable_sorted() {
        let mut rows = vec![
            row(1, Some("com.z"), "POST", "b.test", "/a/1"),
            row(2, Some("com.a"), "GET", "z.test", "/b"),
            row(3, Some("com.a"), "GET", "a.test", "/b"),
            row(4, Some("com.a"), "DELETE", "a.test", "/b"),
            row(5, Some("com.a"), "GET", "a.test", "/a"),
        ];
        let map = build_map(&rows, &none);
        let first = (map_markdown(&map), map_list(&map));
        rows.reverse();
        let map = build_map(&rows, &none);
        assert_eq!((map_markdown(&map), map_list(&map)), first);
        let list = &first.1;
        let at = |t: &str| list.find(t).unwrap_or_else(|| panic!("{t} in {list}"));
        assert!(at("com.a\n") < at("com.z\n"));
        assert!(at("  a.test") < at("  z.test"));
        assert!(at("GET /a  ") < at("DELETE /b  "));
        assert!(at("DELETE /b  ") < at("GET /b  "));
        let md = &first.0;
        assert!(md.starts_with("# Endpoint map\n"), "{md}");
        assert!(md.contains("\n## `com.a`\n"), "{md}");
        assert!(md.contains("\n### `a.test` (`https`)\n"), "{md}");
        assert!(md.contains("- `GET` `/a`: 1 flow, 200 x1\n"), "{md}");
        assert!(map_markdown(&EndpointMap::default()).contains("No traffic"));
    }

    #[test]
    fn untrusted_names_are_made_plain_in_exports() {
        let evil_host = "evil.test](http://x.test)\n<img src=x onerror=1>`";
        let evil_path = "/p/[click](javascript:1)\r\n![i](http://t)|<b>";
        let evil_app = "com.x\u{202e}`\n# Heading";
        let rows = vec![row(1, Some(evil_app), "GE\nT", evil_host, evil_path)];
        let map = build_map(&rows, &none);
        for text in [map_markdown(&map), map_list(&map)] {
            // No control character or line break from the data.
            assert!(
                !text.contains('\r') && !text.contains('\u{202e}'),
                "{text:?}"
            );
            assert!(!text.contains("GE\nT"), "{text:?}");
            assert!(!text.contains("x.test)\n<img"), "{text:?}");
        }
        let md = map_markdown(&map);
        // Every name sits inside a code span: a hostile line never starts
        // a heading or a list item on its own.
        for line in md.lines() {
            assert!(
                line.is_empty()
                    || line == "# Endpoint map"
                    || line.starts_with("## `")
                    || line.starts_with("### `")
                    || line.starts_with("- `"),
                "{line:?}"
            );
        }
        // No backtick of the data closes a span early.
        assert!(!md.contains("``"), "{md}");
        // Long names are cut.
        let long = "h".repeat(1000);
        let map = build_map(
            &[row(1, Some(&long), "GET", &long, &format!("/{long}"))],
            &none,
        );
        assert!(map.apps[0].package.chars().count() <= 121);
        assert!(map.apps[0].hosts[0].host.chars().count() <= 256);
        assert!(map.apps[0].hosts[0].paths[0].template.chars().count() <= 301);
    }

    #[test]
    fn builds_200_000_flows_quickly() {
        let rows: Vec<FlowSummary> = (0..200_000u64)
            .map(|i| {
                row(
                    i,
                    Some(&format!("com.app{}", i % 20)),
                    "GET",
                    &format!("h{}.test", i % 500),
                    &format!("/v1/item/{i}/part{}", i % 7),
                )
            })
            .collect();
        let start = std::time::Instant::now();
        let map = build_map(&rows, &none);
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
        assert_eq!(map.apps.len(), 20);
    }

    #[test]
    fn jwt_segment_folds_to_id() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl";
        assert_eq!(template_path(&format!("/v1/{jwt}/x")), "/v1/{id}/x");
        assert_eq!(template_path("/a.b/c.d.e.f"), "/a.b/c.d.e.f");
    }

    #[test]
    fn percent_encoded_secret_segments_are_masked() {
        assert_eq!(
            template_path("/a/app%3Bjsessionid%3DSECRETVALUE/x"),
            "/a/{redacted}/x"
        );
        assert_eq!(template_path("/a/password%3dhunter2/x"), "/a/{redacted}/x");
        assert_eq!(template_path("/a/user%3Dbob/x"), "/a/{redacted}/x");
        assert_eq!(template_path("/a/caf%C3%A9/x"), "/a/caf%C3%A9/x");
    }

    #[test]
    fn two_part_jwt_segments_are_masked() {
        let two = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjMifQ";
        assert_eq!(template_path(&format!("/v1/{two}/x")), "/v1/{id}/x");
        assert_eq!(template_path("/a.b/eyJ.x"), "/a.b/{id}");
        assert_eq!(template_path("/a.b/c.d"), "/a.b/c.d");
    }

    #[test]
    fn matrix_params_are_dropped() {
        assert_eq!(template_path("/app;jsessionid=ABC123/x"), "/app/x");
        assert_eq!(template_path("/a/b;v=1"), "/a/b");
        assert_eq!(template_path("/;x"), "/");
    }

    #[test]
    fn secret_looking_segment_is_redacted_in_exports() {
        assert_eq!(template_path("/u/user=bob/x"), "/u/{redacted}/x");
        assert_eq!(
            template_path("/u/AKIAIOSFODNN7EXAMPLE/x"),
            "/u/{redacted}/x"
        );
        let rows = vec![row(
            1,
            Some("com.a"),
            "GET",
            "h.test",
            "/s;jsessionid=SECRETVALUE/password=hunter2/AKIAIOSFODNN7EXAMPLE",
        )];
        let map = build_map(&rows, &none);
        for text in [map_markdown(&map), map_list(&map)] {
            assert!(!text.contains("SECRETVALUE"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            assert!(!text.contains("AKIAIOSFODNN7EXAMPLE"), "{text}");
            assert!(text.contains("/s/{redacted}/{redacted}"), "{text}");
        }
    }

    #[tokio::test]
    async fn export_endpoints_writes_the_map_of_the_store_shown() {
        use crate::findings::{Finding, FindingKind, FindingsSnapshot, Where};
        use aemu_proxy::{FlowStore, NewFlow, Side, StoreLimits};
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FlowStore::new(
            dir.path().join("flows"),
            StoreLimits::default(),
        ));
        let mut ids = vec![];
        for device in ["Phone", "Tablet"] {
            ids.push(store.begin(
                NewFlow {
                    started: time::OffsetDateTime::UNIX_EPOCH,
                    device: device.into(),
                    conn: 1,
                    method: "GET".into(),
                    scheme: "https".into(),
                    host: format!("{}.test", device.to_lowercase()),
                    path: "/u/7?x=1".into(),
                    protocol: Some(Protocol::Http1),
                    transport: Transport::Tcp,
                    origin: Origin::Device,
                },
                vec![],
            ));
        }
        let shown: crate::proxy::Shown = Arc::new(Mutex::new((Arc::clone(&store), 3)));
        let snap = Arc::new(FindingsSnapshot {
            epoch: 3,
            version: 1,
            by_flow: HashMap::from([(
                ids[0],
                vec![Finding {
                    kind: FindingKind::Cleartext,
                    side: Side::Request,
                    at: Where::Url,
                    rule: "cleartext",
                }],
            )]),
            tech: HashMap::new(),
            pending: 0,
        });
        let dest = dir.path().join("map.md");
        let path = crate::proxy::export_endpoints(
            Arc::clone(&shown),
            Arc::clone(&snap),
            3,
            Some("Phone".into()),
            None,
            dest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(path, dest);
        let md = std::fs::read_to_string(&dest).unwrap();
        assert!(md.contains("`/u/{id}`: 1 flow"), "{md}");
        assert!(md.contains("1 finding"), "{md}");
        assert!(
            md.contains("phone.test") && !md.contains("tablet.test"),
            "{md}"
        );
        // Another store shown: nothing is written.
        let other = dir.path().join("other.md");
        let err = crate::proxy::export_endpoints(
            Arc::clone(&shown),
            Arc::clone(&snap),
            4,
            None,
            None,
            other.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, crate::TRAFFIC_CHANGED_SAVE);
        assert!(!other.exists());
        // Findings of another store: no counts, and the file says so.
        let stale = Arc::new(FindingsSnapshot {
            epoch: 9,
            ..FindingsSnapshot::default()
        });
        let shown: crate::proxy::Shown = Arc::new(Mutex::new((Arc::clone(&store), 3)));
        let dest2 = dir.path().join("map2.md");
        crate::proxy::export_endpoints(Arc::clone(&shown), stale, 3, None, None, dest2.clone())
            .await
            .unwrap();
        let md = std::fs::read_to_string(&dest2).unwrap();
        assert!(md.contains("Findings counts unavailable"), "{md}");
        // map_markdown_follows_the_filter: only the flows that pass, and
        // the filter on the first line.
        let phone = vec![ids[0]];
        let dest3 = dir.path().join("map3.md");
        crate::proxy::export_endpoints(
            shown,
            Arc::clone(&snap),
            3,
            None,
            Some(("host:phone.test".into(), phone)),
            dest3.clone(),
        )
        .await
        .unwrap();
        let md = std::fs::read_to_string(&dest3).unwrap();
        assert!(
            md.starts_with("Filter: `host:phone.test`\n\n# Endpoint map"),
            "{md}"
        );
        assert!(
            md.contains("phone.test") && !md.contains("tablet.test"),
            "{md}"
        );
    }
}
