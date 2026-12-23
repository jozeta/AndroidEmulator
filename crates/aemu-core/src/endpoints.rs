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

/// How the map groups its endpoints (the Map view's "Group by"; saved per
/// device window as [`MapGrouping::name`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MapGrouping {
    /// App, then site, then path template and method (the first view).
    #[default]
    AppSite,
    /// Site, then the app that connected, then path template and method.
    SiteApp,
    /// Site, then path template and method: every app together.
    Site,
    /// One row per endpoint (site, path template and method), no tree.
    Flat,
}

impl MapGrouping {
    /// Every grouping, in the menu's order.
    pub const ALL: [MapGrouping; 4] = [
        MapGrouping::AppSite,
        MapGrouping::SiteApp,
        MapGrouping::Site,
        MapGrouping::Flat,
    ];

    /// The menu's words.
    pub fn label(self) -> &'static str {
        match self {
            MapGrouping::AppSite => "App › Site",
            MapGrouping::SiteApp => "Site › App",
            MapGrouping::Site => "Site",
            MapGrouping::Flat => "Flat list",
        }
    }

    /// The stored name (a fixed word, never free text).
    pub fn name(self) -> &'static str {
        match self {
            MapGrouping::AppSite => "app_site",
            MapGrouping::SiteApp => "site_app",
            MapGrouping::Site => "site",
            MapGrouping::Flat => "flat",
        }
    }

    /// The grouping stored as `name`; none for a name this version
    /// doesn't know.
    pub fn from_name(name: &str) -> Option<MapGrouping> {
        MapGrouping::ALL.into_iter().find(|g| g.name() == name)
    }
}

/// One path template of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathNode {
    pub template: String,
    /// By method name.
    pub methods: Vec<MethodNode>,
}

/// What a node of the tree names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// An app (as inferred; `unknown` when not known).
    App,
    /// A site (a host).
    Site,
}

/// One group of the tree: an app or a site. A node has either `children`
/// (the outer level of App › Site and Site › App) or `paths` (the inner
/// level, and every node of Site); the tree is at most two levels deep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapNode {
    pub kind: NodeKind,
    pub name: String,
    /// A site's schemes (empty for an app).
    pub schemes: BTreeSet<String>,
    /// By name.
    pub children: Vec<MapNode>,
    /// Children left out by the site cap.
    pub more_children: usize,
    /// By template.
    pub paths: Vec<PathNode>,
    /// Templates left out by the cap.
    pub more_paths: usize,
}

/// One endpoint of the flat list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatEndpoint {
    pub host: String,
    pub template: String,
    /// The method and its numbers.
    pub method: MethodNode,
    /// The apps that used it, by name (`unknown`, its own entry, when some
    /// flows have no app); at most [`APPS_KEPT`].
    pub apps: Vec<String>,
    /// Apps left out.
    pub more_apps: usize,
}

/// App names kept per flat endpoint.
pub const APPS_KEPT: usize = 8;

/// The map, grouped as `grouping` says: a tree in `nodes`, or the flat list
/// in `flat` (busiest first).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EndpointMap {
    pub grouping: MapGrouping,
    /// By name.
    pub nodes: Vec<MapNode>,
    /// Top-level groups left out by the cap: every inner group of theirs
    /// was left out (named by [`top_word`]).
    pub more_nodes: usize,
    pub flat: Vec<FlatEndpoint>,
    /// Endpoints left out by the caps (Flat list).
    pub more_flat: usize,
}

impl EndpointMap {
    /// Whether no flow is in it.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.flat.is_empty() && self.more_nodes == 0 && self.more_flat == 0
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

/// One innermost group being counted: an (app, site) pair, or a site.
#[derive(Default)]
struct LeafAcc {
    schemes: BTreeSet<String>,
    count: u64,
    paths: BTreeMap<String, BTreeMap<String, MethodNode>>,
    /// Flat list only: the apps of each (template, method).
    apps: BTreeMap<(String, String), BTreeSet<String>>,
}

/// The map of `rows`, `findings` giving the findings of a flow, grouped by
/// app and site.
pub fn build_map(rows: &[FlowSummary], findings: &dyn Fn(FlowId) -> usize) -> EndpointMap {
    build_map_where(rows, MapGrouping::AppSite, &|_| true, findings)
}

/// The map of the `rows` that `keep` accepts, grouped as `grouping` says.
pub fn build_map_where(
    rows: &[FlowSummary],
    grouping: MapGrouping,
    keep: &dyn Fn(&FlowSummary) -> bool,
    findings: &dyn Fn(FlowId) -> usize,
) -> EndpointMap {
    build_capped(rows, grouping, keep, findings, MAX_HOSTS, MAX_TEMPLATES)
}

/// One pass over the rows into the innermost groups (by outer, then inner
/// name; Site and Flat list have one inner group per site, named ""), then
/// the busiest `max_hosts` innermost groups and `max_templates` templates
/// kept, and the tree or the list made from them.
fn build_capped(
    rows: &[FlowSummary],
    grouping: MapGrouping,
    keep: &dyn Fn(&FlowSummary) -> bool,
    findings: &dyn Fn(FlowId) -> usize,
    max_hosts: usize,
    max_templates: usize,
) -> EndpointMap {
    let flat = grouping == MapGrouping::Flat;
    let mut acc: BTreeMap<String, BTreeMap<String, LeafAcc>> = BTreeMap::new();
    for r in rows.iter().filter(|r| keep(r)) {
        let host = plain(&r.host, HOST_CHARS);
        let (outer, inner) = match grouping {
            MapGrouping::AppSite => (plain(r.package_label(), APP_CHARS), host),
            MapGrouping::SiteApp => (host, plain(r.package_label(), APP_CHARS)),
            MapGrouping::Site | MapGrouping::Flat => (host, String::new()),
        };
        let leaf = acc.entry(outer).or_default().entry(inner).or_default();
        leaf.count += 1;
        let scheme = plain(&r.scheme, SCHEME_CHARS);
        if !scheme.is_empty() {
            leaf.schemes.insert(scheme);
        }
        let template = plain(&template_path(&r.path), TEMPLATE_CHARS);
        let method = plain(&r.method, METHOD_CHARS);
        if flat {
            leaf.apps
                .entry((template.clone(), method.clone()))
                .or_default()
                .insert(plain(r.package_label(), APP_CHARS));
        }
        let node = leaf
            .paths
            .entry(template)
            .or_default()
            .entry(method)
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
    let groups: Vec<(String, Vec<(String, LeafAcc)>)> = acc
        .into_iter()
        .map(|(a, leaves)| (a, leaves.into_iter().collect()))
        .collect();
    // Innermost groups: the busiest are kept.
    let mut ranked: Vec<(u64, usize, usize)> = groups
        .iter()
        .enumerate()
        .flat_map(|(oi, (_, leaves))| {
            leaves
                .iter()
                .enumerate()
                .map(move |(li, (_, l))| (l.count, oi, li))
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    let mut kept_leaf: Vec<Vec<bool>> = groups.iter().map(|(_, l)| vec![false; l.len()]).collect();
    for &(_, oi, li) in ranked.iter().take(max_hosts) {
        if let Some(k) = kept_leaf.get_mut(oi).and_then(|v| v.get_mut(li)) {
            *k = true;
        }
    }
    // Templates of the kept groups: the busiest are kept.
    let mut ranked: Vec<(u64, usize, usize, usize)> = Vec::new();
    for (oi, (_, leaves)) in groups.iter().enumerate() {
        for (li, (_, l)) in leaves.iter().enumerate() {
            if kept_leaf[oi][li] {
                for (pi, m) in l.paths.values().enumerate() {
                    let count = m.values().map(|n| u64::from(n.count)).sum();
                    ranked.push((count, oi, li, pi));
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
        .map(|&(_, oi, li, pi)| (oi, li, pi))
        .collect();
    let mut map = EndpointMap {
        grouping,
        ..EndpointMap::default()
    };
    for (oi, (outer, leaves)) in groups.into_iter().enumerate() {
        let total = leaves.len();
        let mut all_schemes = BTreeSet::new();
        let mut children = Vec::new();
        for (li, (inner, mut l)) in leaves.into_iter().enumerate() {
            all_schemes.extend(l.schemes.iter().cloned());
            if !kept_leaf[oi][li] {
                if flat {
                    map.more_flat += l.paths.values().map(BTreeMap::len).sum::<usize>();
                }
                continue;
            }
            let mut left_out = 0;
            let mut paths = Vec::new();
            for (pi, (template, methods)) in std::mem::take(&mut l.paths).into_iter().enumerate() {
                if kept_path.contains(&(oi, li, pi)) {
                    paths.push(PathNode {
                        template,
                        methods: methods.into_values().collect(),
                    });
                } else {
                    left_out += if flat { methods.len() } else { 1 };
                }
            }
            if flat {
                map.more_flat += left_out;
                for path in paths {
                    for m in path.methods {
                        let names = l
                            .apps
                            .remove(&(path.template.clone(), m.method.clone()))
                            .unwrap_or_default();
                        let more_apps = names.len().saturating_sub(APPS_KEPT);
                        map.flat.push(FlatEndpoint {
                            host: outer.clone(),
                            template: path.template.clone(),
                            method: m,
                            apps: names.into_iter().take(APPS_KEPT).collect(),
                            more_apps,
                        });
                    }
                }
                continue;
            }
            let (kind, schemes) = match grouping {
                MapGrouping::SiteApp => (NodeKind::App, BTreeSet::new()),
                _ => (NodeKind::Site, l.schemes),
            };
            let name = if grouping == MapGrouping::Site {
                outer.clone()
            } else {
                inner
            };
            children.push(MapNode {
                kind,
                name,
                schemes,
                children: Vec::new(),
                more_children: 0,
                paths,
                more_paths: left_out,
            });
        }
        match grouping {
            MapGrouping::Flat => {}
            MapGrouping::Site => match children.pop() {
                Some(node) => map.nodes.push(node),
                None => map.more_nodes += 1,
            },
            // An outer group whose every inner group the cap left out gets
            // no node, so the cap bounds the top level too.
            MapGrouping::AppSite | MapGrouping::SiteApp if children.is_empty() => {
                map.more_nodes += 1;
            }
            MapGrouping::AppSite | MapGrouping::SiteApp => {
                let (kind, schemes) = if grouping == MapGrouping::AppSite {
                    (NodeKind::App, BTreeSet::new())
                } else {
                    (NodeKind::Site, all_schemes)
                };
                map.nodes.push(MapNode {
                    kind,
                    name: outer,
                    schemes,
                    more_children: total - children.len(),
                    children,
                    paths: Vec::new(),
                    more_paths: 0,
                });
            }
        }
    }
    // The flat list: busiest first, then by site, path and method.
    map.flat.sort_by(|a, b| {
        b.method
            .count
            .cmp(&a.method.count)
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.template.cmp(&b.template))
            .then_with(|| a.method.method.cmp(&b.method.method))
    });
    map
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

/// What a node's left-out children are called.
fn children_word(node: &MapNode) -> &'static str {
    match node.kind {
        NodeKind::App => "sites",
        NodeKind::Site => "apps",
    }
}

/// What the top-level groups left out (`EndpointMap::more_nodes`) are
/// called: apps in App › Site, sites otherwise.
pub fn top_word(grouping: MapGrouping) -> &'static str {
    if grouping == MapGrouping::AppSite {
        "apps"
    } else {
        "sites"
    }
}

/// A flat endpoint's apps in words: "com.a, unknown" (and "and 3 more").
fn apps_words(e: &FlatEndpoint, name: impl Fn(&str) -> String) -> String {
    let mut out = e
        .apps
        .iter()
        .map(|a| name(a))
        .collect::<Vec<_>>()
        .join(", ");
    if e.more_apps > 0 {
        out.push_str(&format!(" and {} more", e.more_apps));
    }
    out
}

/// The map as a plain list (for the clipboard), as it is grouped: each
/// group indented under its parent, then `METHOD template` with its
/// numbers; the flat list one line per endpoint. Names are already plain.
pub fn map_list(map: &EndpointMap) -> String {
    let mut out = String::new();
    if map.grouping == MapGrouping::Flat {
        for e in &map.flat {
            out.push_str(&format!(
                "{} {} {}  {}  apps: {}\n",
                e.host,
                e.method.method,
                e.template,
                method_facts(&e.method),
                apps_words(e, str::to_owned)
            ));
        }
        if map.more_flat > 0 {
            out.push_str(&format!("{} more endpoints not shown\n", map.more_flat));
        }
        return out;
    }
    for node in &map.nodes {
        node_list(&mut out, node, "");
    }
    if map.more_nodes > 0 {
        out.push_str(&format!(
            "{} more {} not shown\n",
            map.more_nodes,
            top_word(map.grouping)
        ));
    }
    out
}

fn node_list(out: &mut String, node: &MapNode, indent: &str) {
    out.push_str(indent);
    out.push_str(&node.name);
    if !node.schemes.is_empty() {
        let schemes: Vec<&str> = node.schemes.iter().map(String::as_str).collect();
        out.push_str(&format!(" ({})", schemes.join(", ")));
    }
    out.push('\n');
    let inner = format!("{indent}  ");
    for child in &node.children {
        node_list(out, child, &inner);
    }
    for path in &node.paths {
        for m in &path.methods {
            out.push_str(&format!(
                "{inner}{} {}  {}\n",
                m.method,
                path.template,
                method_facts(m)
            ));
        }
    }
    if node.more_paths > 0 {
        out.push_str(&format!("{inner}{} more not shown\n", node.more_paths));
    }
    if node.more_children > 0 {
        out.push_str(&format!(
            "{inner}{} more {} not shown\n",
            node.more_children,
            children_word(node)
        ));
    }
}

/// A node's name as a code span, by its kind's cap.
fn md_name(node: &MapNode) -> String {
    match node.kind {
        NodeKind::App => md_code(&node.name, APP_CHARS + 1),
        NodeKind::Site => md_code(&node.name, HOST_CHARS + 1),
    }
}

/// The map as Markdown, as it is grouped: a heading per group (a
/// sub-heading for the inner level) and one bullet per template and
/// method; the flat list one bullet per endpoint. Every name is a code
/// span.
pub fn map_markdown(map: &EndpointMap) -> String {
    let mut out = String::from("# Endpoint map\n");
    if map.is_empty() {
        out.push_str("\nNo traffic recorded.\n");
        return out;
    }
    out.push_str(&format!("\nGrouped by {}.\n", map.grouping.label()));
    if map.grouping == MapGrouping::Flat {
        out.push('\n');
        for e in &map.flat {
            out.push_str(&format!(
                "- {} {} {}: {}; apps {}\n",
                md_code(&e.host, HOST_CHARS + 1),
                md_code(&e.method.method, METHOD_CHARS + 1),
                md_code(&e.template, TEMPLATE_CHARS + 1),
                method_facts(&e.method),
                apps_words(e, |a| md_code(a, APP_CHARS + 1))
            ));
        }
        if map.more_flat > 0 {
            out.push_str(&format!("\n{} more endpoints not shown\n", map.more_flat));
        }
        return out;
    }
    for node in &map.nodes {
        node_markdown(&mut out, node, "##");
    }
    if map.more_nodes > 0 {
        out.push_str(&format!(
            "\n{} more {} not shown\n",
            map.more_nodes,
            top_word(map.grouping)
        ));
    }
    out
}

fn node_markdown(out: &mut String, node: &MapNode, heading: &str) {
    out.push_str(&format!("\n{heading} {}", md_name(node)));
    if !node.schemes.is_empty() {
        let schemes: Vec<&str> = node.schemes.iter().map(String::as_str).collect();
        out.push_str(&format!(" ({})", md_code(&schemes.join(", "), 64)));
    }
    out.push('\n');
    for child in &node.children {
        node_markdown(out, child, "###");
    }
    if !node.paths.is_empty() || node.more_paths > 0 {
        out.push('\n');
    }
    for path in &node.paths {
        for m in &path.methods {
            out.push_str(&format!(
                "- {} {}: {}\n",
                md_code(&m.method, METHOD_CHARS + 1),
                md_code(&path.template, TEMPLATE_CHARS + 1),
                method_facts(m)
            ));
        }
    }
    if node.more_paths > 0 {
        out.push_str(&format!("- {} more not shown\n", node.more_paths));
    }
    if node.more_children > 0 {
        out.push_str(&format!(
            "\n{} more {} not shown\n",
            node.more_children,
            children_word(node)
        ));
    }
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
            app_source: aemu_proxy::AppSource::Inferred,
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
        let names: Vec<&str> = map.nodes.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["com.a", "com.b", "unknown"]);
        let b = &map.nodes[1];
        assert_eq!(b.children.len(), 2);
        let api = &b.children[0];
        assert_eq!(api.name, "api.test");
        assert_eq!(api.schemes.iter().collect::<Vec<_>>(), ["https"]);
        assert_eq!(api.paths.len(), 1);
        assert_eq!(api.paths[0].template, "/users/{id}");
        let methods: Vec<(&str, u32)> = api.paths[0]
            .methods
            .iter()
            .map(|m| (m.method.as_str(), m.count))
            .collect();
        assert_eq!(methods, [("GET", 2), ("POST", 1)]);
        assert_eq!(b.children[1].name, "cdn.test");
        assert!(!map.is_empty());
        assert!(build_map(&[], &none).is_empty());
        // The scope filter leaves rows out.
        let only_a = build_map_where(
            &rows,
            MapGrouping::AppSite,
            &|r| r.package.as_deref() == Some("com.a"),
            &none,
        );
        assert_eq!(only_a.nodes.len(), 1);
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
        let m = &map.nodes[0].children[0].paths[0].methods[0];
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
        let map = build_capped(&rows, MapGrouping::AppSite, &|_| true, &none, 2, 100);
        let app = &map.nodes[0];
        let hosts: Vec<&str> = app.children.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(hosts, ["a.test", "b.test"]);
        assert_eq!(app.more_children, 3);
        let map = build_capped(&rows, MapGrouping::AppSite, &|_| true, &none, 10, 3);
        let kept: usize = map.nodes[0].children.iter().map(|h| h.paths.len()).sum();
        let left: usize = map.nodes[0].children.iter().map(|h| h.more_paths).sum();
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
                    || line == "Grouped by App › Site."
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
        assert!(map.nodes[0].name.chars().count() <= 121);
        assert!(map.nodes[0].children[0].name.chars().count() <= 256);
        assert!(map.nodes[0].children[0].paths[0].template.chars().count() <= 301);
    }

    fn grouped(rows: &[FlowSummary], g: MapGrouping) -> EndpointMap {
        build_map_where(rows, g, &|_| true, &none)
    }

    fn names(nodes: &[MapNode]) -> Vec<&str> {
        nodes.iter().map(|n| n.name.as_str()).collect()
    }

    fn sample_rows() -> Vec<FlowSummary> {
        vec![
            row(1, Some("com.b"), "GET", "api.test", "/users/1"),
            row(2, Some("com.b"), "GET", "api.test", "/users/2?x=1"),
            row(3, Some("com.b"), "POST", "api.test", "/users/3"),
            row(4, Some("com.b"), "GET", "cdn.test", "/logo.png"),
            row(5, Some("com.a"), "GET", "api.test", "/users/9"),
            row(6, None, "GET", "api.test", "/users/4"),
        ]
    }

    #[test]
    fn grouping_names_labels_and_default() {
        assert_eq!(MapGrouping::default(), MapGrouping::AppSite);
        for g in MapGrouping::ALL {
            assert_eq!(MapGrouping::from_name(g.name()), Some(g));
        }
        let labels: Vec<&str> = MapGrouping::ALL.iter().map(|g| g.label()).collect();
        assert_eq!(labels, ["App › Site", "Site › App", "Site", "Flat list"]);
        assert_eq!(MapGrouping::from_name("domain"), None);
        assert_eq!(MapGrouping::from_name(""), None);
    }

    #[test]
    fn app_site_is_todays_tree() {
        let map = grouped(&sample_rows(), MapGrouping::AppSite);
        assert_eq!(map.grouping, MapGrouping::AppSite);
        assert_eq!(names(&map.nodes), ["com.a", "com.b", "unknown"]);
        assert!(map.nodes.iter().all(|n| n.kind == NodeKind::App));
        let b = &map.nodes[1];
        assert_eq!(names(&b.children), ["api.test", "cdn.test"]);
        assert!(b.children.iter().all(|n| n.kind == NodeKind::Site));
        assert!(b.paths.is_empty());
        let api = &b.children[0];
        assert_eq!(api.schemes.iter().collect::<Vec<_>>(), ["https"]);
        assert_eq!(api.paths[0].template, "/users/{id}");
        assert!(map.flat.is_empty());
    }

    #[test]
    fn site_app_puts_each_app_under_its_site() {
        let map = grouped(&sample_rows(), MapGrouping::SiteApp);
        assert_eq!(names(&map.nodes), ["api.test", "cdn.test"]);
        let api = &map.nodes[0];
        assert_eq!(api.kind, NodeKind::Site);
        assert_eq!(api.schemes.iter().collect::<Vec<_>>(), ["https"]);
        // The unknown app stays its own group, never merged.
        assert_eq!(names(&api.children), ["com.a", "com.b", "unknown"]);
        assert!(api.children.iter().all(|n| n.kind == NodeKind::App));
        let b = &api.children[1];
        let methods: Vec<(&str, u32)> = b.paths[0]
            .methods
            .iter()
            .map(|m| (m.method.as_str(), m.count))
            .collect();
        assert_eq!(methods, [("GET", 2), ("POST", 1)]);
        assert_eq!(names(&map.nodes[1].children), ["com.b"]);
    }

    #[test]
    fn site_merges_every_app() {
        let map = grouped(&sample_rows(), MapGrouping::Site);
        assert_eq!(names(&map.nodes), ["api.test", "cdn.test"]);
        let api = &map.nodes[0];
        assert!(api.children.is_empty());
        assert_eq!(api.paths.len(), 1);
        let methods: Vec<(&str, u32)> = api.paths[0]
            .methods
            .iter()
            .map(|m| (m.method.as_str(), m.count))
            .collect();
        assert_eq!(methods, [("GET", 4), ("POST", 1)]);
    }

    #[test]
    fn flat_lists_each_endpoint_with_its_apps() {
        let map = grouped(&sample_rows(), MapGrouping::Flat);
        assert!(map.nodes.is_empty());
        assert!(!map.is_empty());
        let rows: Vec<(&str, &str, &str, u32)> = map
            .flat
            .iter()
            .map(|e| {
                (
                    e.host.as_str(),
                    e.method.method.as_str(),
                    e.template.as_str(),
                    e.method.count,
                )
            })
            .collect();
        // Busiest first, then site, path and method.
        assert_eq!(
            rows,
            [
                ("api.test", "GET", "/users/{id}", 4),
                ("api.test", "POST", "/users/{id}", 1),
                ("cdn.test", "GET", "/logo.png", 1),
            ]
        );
        // "unknown" is its own entry beside the named apps.
        assert_eq!(map.flat[0].apps, ["com.a", "com.b", "unknown"]);
        assert_eq!(map.flat[1].apps, ["com.b"]);
        assert_eq!(map.flat[0].more_apps, 0);
        // Only unknown flows: the app is "unknown".
        let only = grouped(&[row(1, None, "GET", "x.test", "/")], MapGrouping::Flat);
        assert_eq!(only.flat[0].apps, ["unknown"]);
    }

    #[test]
    fn flat_keeps_few_app_names_and_counts_the_rest() {
        let rows: Vec<FlowSummary> = (0..APPS_KEPT as u64 + 3)
            .map(|i| row(i, Some(&format!("com.a{i:02}")), "GET", "h.test", "/"))
            .collect();
        let map = grouped(&rows, MapGrouping::Flat);
        assert_eq!(map.flat[0].apps.len(), APPS_KEPT);
        assert_eq!(map.flat[0].more_apps, 3);
    }

    #[test]
    fn caps_hold_in_every_grouping() {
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
        let all = |_: &FlowSummary| true;
        let site = build_capped(&rows, MapGrouping::Site, &all, &none, 2, 100);
        assert_eq!(names(&site.nodes), ["a.test", "b.test"]);
        assert_eq!(site.more_nodes, 3);
        let site_app = build_capped(&rows, MapGrouping::SiteApp, &all, &none, 2, 100);
        // A site whose apps were all left out gets no node: it is counted.
        assert_eq!(names(&site_app.nodes), ["a.test", "b.test"]);
        assert_eq!(site_app.more_nodes, 3);
        assert!(
            map_list(&site_app).contains("3 more sites not shown"),
            "{}",
            map_list(&site_app)
        );
        assert!(map_list(&site).contains("3 more sites not shown"));
        assert!(map_markdown(&site).contains("3 more sites not shown"));
        let flat = build_capped(&rows, MapGrouping::Flat, &all, &none, 10, 3);
        assert_eq!(flat.flat.len(), 3);
        assert_eq!(flat.more_flat, 12);
        let flat = build_capped(&rows, MapGrouping::Flat, &all, &none, 2, 100);
        assert_eq!((flat.flat.len(), flat.more_flat), (9, 6));
        for map in [site, site_app, flat] {
            assert!(map_list(&map).contains("more"), "{}", map_list(&map));
            assert!(
                map_markdown(&map).contains("more"),
                "{}",
                map_markdown(&map)
            );
        }
    }

    #[test]
    fn the_host_cap_bounds_the_top_level_in_every_grouping() {
        // 30 hosts, each used by 3 apps, and 30 apps: whichever level is
        // on top, at most `max_hosts` nodes are made; the rest are counted.
        let mut rows = Vec::new();
        let mut id = 0;
        for h in 0..30 {
            for a in 0..3 {
                id += 1;
                let app = format!("com.a{}", (h + a * 10) % 30);
                rows.push(row(id, Some(&app), "GET", &format!("h{h:02}.test"), "/"));
            }
        }
        let all = |_: &FlowSummary| true;
        for g in [
            MapGrouping::AppSite,
            MapGrouping::SiteApp,
            MapGrouping::Site,
        ] {
            let map = build_capped(&rows, g, &all, &none, 4, 100);
            assert!(map.nodes.len() <= 4, "{g:?}: {} nodes", map.nodes.len());
            let leaves: usize = map
                .nodes
                .iter()
                .map(|n| n.children.len().max(usize::from(!n.paths.is_empty())))
                .sum();
            assert!(leaves <= 4, "{g:?}: {leaves} groups");
            assert!(map.more_nodes > 0, "{g:?}");
            // Every node shown holds something.
            assert!(
                map.nodes
                    .iter()
                    .all(|n| !n.children.is_empty() || !n.paths.is_empty()),
                "{g:?}"
            );
            let word = if g == MapGrouping::AppSite {
                "apps"
            } else {
                "sites"
            };
            let text = map_list(&map);
            assert!(
                text.contains(&format!("{} more {word} not shown", map.more_nodes)),
                "{g:?}: {text}"
            );
        }
    }

    #[test]
    fn exports_follow_the_grouping() {
        let rows = sample_rows();
        let list = map_list(&grouped(&rows, MapGrouping::SiteApp));
        assert!(
            list.starts_with("api.test (https)\n  com.a\n    GET /users/{id}  1 flow"),
            "{list}"
        );
        let list = map_list(&grouped(&rows, MapGrouping::Site));
        assert!(
            list.starts_with("api.test (https)\n  GET /users/{id}  4 flows"),
            "{list}"
        );
        let list = map_list(&grouped(&rows, MapGrouping::Flat));
        assert!(
            list.starts_with(
                "api.test GET /users/{id}  4 flows, 200 x4  apps: com.a, com.b, unknown\n"
            ),
            "{list}"
        );
        let md = map_markdown(&grouped(&rows, MapGrouping::SiteApp));
        assert!(md.contains("Grouped by Site › App."), "{md}");
        assert!(md.contains("\n## `api.test` (`https`)\n"), "{md}");
        assert!(md.contains("\n### `com.b`\n"), "{md}");
        let md = map_markdown(&grouped(&rows, MapGrouping::Site));
        assert!(md.contains("\n## `api.test` (`https`)\n"), "{md}");
        assert!(md.contains("- `GET` `/users/{id}`: 4 flows"), "{md}");
        let md = map_markdown(&grouped(&rows, MapGrouping::Flat));
        assert!(
            md.contains("- `api.test` `GET` `/users/{id}`: 4 flows, 200 x4; apps `com.a`, `com.b`, `unknown`\n"),
            "{md}"
        );
        let md = map_markdown(&grouped(&rows, MapGrouping::AppSite));
        assert!(md.contains("Grouped by App › Site."), "{md}");
    }

    #[test]
    fn untrusted_names_are_plain_in_every_grouping() {
        let evil_host = "evil.test](http://x.test)\n<img src=x onerror=1>`";
        let evil_path = "/p/[click](javascript:1)\r\n![i](http://t)|<b>";
        let evil_app = "com.x\u{202e}`\n# Heading";
        let rows = vec![row(1, Some(evil_app), "GE\nT", evil_host, evil_path)];
        for g in MapGrouping::ALL {
            let map = grouped(&rows, g);
            for text in [map_markdown(&map), map_list(&map)] {
                assert!(
                    !text.contains('\r') && !text.contains('\u{202e}'),
                    "{g:?} {text:?}"
                );
                assert!(!text.contains("GE\nT"), "{g:?} {text:?}");
                assert!(!text.contains("x.test)\n<img"), "{g:?} {text:?}");
            }
            let md = map_markdown(&map);
            for line in md.lines() {
                assert!(
                    line.is_empty()
                        || line == "# Endpoint map"
                        || line.starts_with("Grouped by ")
                        || line.starts_with("## `")
                        || line.starts_with("### `")
                        || line.starts_with("- `"),
                    "{g:?} {line:?}"
                );
            }
            assert!(!md.contains("``"), "{g:?} {md}");
        }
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
        assert_eq!(map.nodes.len(), 20);
    }

    #[test]
    fn jwt_segment_folds_to_id() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-jwt-token.detected-jwt-token -- fake test value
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
        let two = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjMifQ"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-jwt-token.detected-jwt-token -- fake test value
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
            MapGrouping::Flat,
            None,
            dest.clone(),
        )
        .await
        .unwrap();
        assert_eq!(path, dest);
        let md = std::fs::read_to_string(&dest).unwrap();
        // The file follows the grouping shown.
        assert!(md.contains("Grouped by Flat list."), "{md}");
        assert!(
            md.contains("- `phone.test` `GET` `/u/{id}`: 1 flow"),
            "{md}"
        );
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
            MapGrouping::AppSite,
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
        crate::proxy::export_endpoints(
            Arc::clone(&shown),
            stale,
            3,
            None,
            MapGrouping::AppSite,
            None,
            dest2.clone(),
        )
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
            MapGrouping::SiteApp,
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
