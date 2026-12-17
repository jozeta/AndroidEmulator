//! The Traffic tab's Map view: the endpoints the traffic shows, grouped by
//! app, then host, then path template (`/users/{id}`), then method, with
//! counts, status classes, errors and findings (`⚑ n`). A click on a method
//! shows its flows in the Flows view (`package:` `host:` `method:` `path:`);
//! "Copy list" puts the map on the clipboard as plain text and "Save as
//! Markdown…" writes it (`ProxyCommand::ExportEndpoints`).
//!
//! The map is built by `aemu_core::build_map_where` and rebuilt at most once
//! a second, never every frame. Names came from the device and the network:
//! the core made them plain and cut them.

use super::traffic_filters as filt;
use crate::widgets::{muted, truncate};
use aemu_core::{EndpointMap, HostNode, MethodNode, PathNode};
use egui::{Button, CollapsingHeader, Label, RichText, Ui};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Copies the map as a plain list.
pub const COPY_LIST: &str = "Copy list";
/// Saves the map as a Markdown file.
pub const SAVE_MARKDOWN: &str = "Save as Markdown…";
/// Under the buttons: what the map is, and what a click does.
pub const ABOUT_LINE: &str = "Endpoints by app and host. Numbers in a path ({id}) stand for ids; queries are left out. Click a method to see its flows in the Flows view.";
/// No flows (in scope).
pub const EMPTY_LINE: &str = "No traffic to map yet.";
/// Why the buttons are off.
pub const NOTHING_TO_EXPORT: &str = "No traffic to export yet";
/// The map is rebuilt at most this often.
pub const REBUILD_EVERY: Duration = Duration::from_secs(1);
/// Path templates drawn per host (the list and the Markdown have them all).
const DRAWN_TEMPLATES: usize = 300;
/// Characters of a template drawn.
const TEMPLATE_SHOWN: usize = 160;
/// A host is open at first when its app has at most this many hosts.
const OPEN_HOSTS_UP_TO: usize = 8;

/// The part of `template` before its first `{id}`, as the `path:` filter's
/// text; none when that is only `/` (it would match everything).
pub fn path_prefix(template: &str) -> Option<&str> {
    let prefix = template.split("{id}").next().unwrap_or_default();
    (prefix != "/" && !prefix.is_empty()).then_some(prefix)
}

/// The Flows filter for an app, and optionally a host, a method and a path
/// template.
pub fn filter_query(
    package: &str,
    host: Option<&str>,
    method: Option<&str>,
    template: Option<&str>,
) -> String {
    let mut parts = Vec::new();
    for (key, value) in [
        ("package", Some(package)),
        ("host", host),
        ("method", method),
    ] {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            parts.push(filt::token(false, key, v));
        }
    }
    if let Some(p) = template.and_then(path_prefix) {
        parts.push(filt::token(false, "path", p));
    }
    parts.join(" ")
}

/// Statuses as classes: "2xx 10 · 4xx 2".
fn status_classes(statuses: &BTreeMap<u16, u32>) -> String {
    let mut classes: BTreeMap<u16, u32> = BTreeMap::new();
    for (status, n) in statuses {
        let c = if (100..600).contains(status) {
            status / 100
        } else {
            0
        };
        let total = classes.entry(c).or_insert(0);
        *total = total.saturating_add(*n);
    }
    classes
        .into_iter()
        .map(|(c, n)| match c {
            0 => format!("other {n}"),
            c => format!("{c}xx {n}"),
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// What follows a method's chip: status classes, errors and findings.
fn facts_line(m: &MethodNode) -> String {
    let mut parts = Vec::new();
    let classes = status_classes(&m.statuses);
    if !classes.is_empty() {
        parts.push(classes);
    }
    if m.errors > 0 {
        parts.push(format!(
            "{} {}",
            m.errors,
            if m.errors == 1 { "error" } else { "errors" }
        ));
    }
    if m.findings > 0 {
        parts.push(format!("⚑ {}", m.findings));
    }
    parts.join(" · ")
}

/// What the view asks of the tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointsAction {
    /// Show the Flows view with this filter.
    Filter(String),
    /// Put this text on the clipboard.
    Copy(String),
    /// Ask where to save the Markdown.
    SaveMarkdown,
}

/// The scope a map was made for: the device, and whether every device.
pub type Scope = (String, bool);

#[derive(Debug)]
struct Cached {
    scope: Scope,
    data: u64,
    built: Instant,
    map: Arc<EndpointMap>,
}

/// The map as last built.
#[derive(Debug, Default)]
pub struct EndpointsView {
    cache: Option<Cached>,
}

impl EndpointsView {
    /// The map for `scope` and `data` (a number that changes whenever the
    /// rows or the findings do). Built again only when `data` changed and a
    /// second has passed since the last build, or at once when the scope
    /// changed. The flag says the map shown is older than the data: draw
    /// again once the second is up.
    pub fn map(
        &mut self,
        now: Instant,
        scope: Scope,
        data: u64,
        build: impl FnOnce() -> EndpointMap,
    ) -> (Arc<EndpointMap>, bool) {
        if let Some(c) = &self.cache
            && c.scope == scope
        {
            if c.data == data {
                return (Arc::clone(&c.map), false);
            }
            if now.saturating_duration_since(c.built) < REBUILD_EVERY {
                return (Arc::clone(&c.map), true);
            }
        }
        let map = Arc::new(build());
        self.cache = Some(Cached {
            scope,
            data,
            built: now,
            map: Arc::clone(&map),
        });
        (map, false)
    }

    /// The time left until the map may be built again (zero if now).
    pub fn wait(&self, now: Instant) -> Duration {
        self.cache.as_ref().map_or(Duration::ZERO, |c| {
            REBUILD_EVERY.saturating_sub(now.saturating_duration_since(c.built))
        })
    }

    /// The view. `every_device` is the tab's scope switch.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        map: &EndpointMap,
        every_device: &mut bool,
    ) -> Option<EndpointsAction> {
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            let copy = ui.add_enabled(!map.is_empty(), Button::new(COPY_LIST));
            let save = ui.add_enabled(!map.is_empty(), Button::new(SAVE_MARKDOWN));
            if map.is_empty() {
                copy.on_disabled_hover_text(NOTHING_TO_EXPORT);
                save.on_disabled_hover_text(NOTHING_TO_EXPORT);
            } else {
                if copy.on_hover_text("Copy the map as plain text").clicked() {
                    action = Some(EndpointsAction::Copy(aemu_core::map_list(map)));
                }
                if save
                    .on_hover_text("Save the map as a Markdown file")
                    .clicked()
                {
                    action = Some(EndpointsAction::SaveMarkdown);
                }
            }
            ui.checkbox(every_device, "All devices")
                .on_hover_text("Endpoints of every device's flows, not only this device's");
        });
        let note = crate::theme::palette_of(ui).muted;
        ui.add(Label::new(RichText::new(ABOUT_LINE).color(note)).wrap());
        if map.is_empty() {
            ui.add_space(8.0);
            ui.label(EMPTY_LINE);
            return action;
        }
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .id_salt(("endpoint-map", id))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for app in &map.apps {
                    let open_hosts = app.hosts.len() <= OPEN_HOSTS_UP_TO;
                    CollapsingHeader::new(format!(
                        "{} · {}",
                        app.package,
                        count(app.hosts.len() + app.more_hosts, "host")
                    ))
                    .id_salt(("map-app", id, &app.package))
                    .default_open(true)
                    .show(ui, |ui| {
                        if ui.button("Show this app's flows").clicked() {
                            action = Some(EndpointsAction::Filter(filter_query(
                                &app.package,
                                None,
                                None,
                                None,
                            )));
                        }
                        for host in &app.hosts {
                            host_ui(ui, id, &app.package, host, open_hosts, &mut action);
                        }
                        if app.more_hosts > 0 {
                            muted(ui, format!("{} more hosts not shown", app.more_hosts));
                        }
                    });
                }
            });
        action
    }
}

fn count(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

/// One host: its templates, each with a chip per method.
fn host_ui(
    ui: &mut Ui,
    id: &str,
    package: &str,
    host: &HostNode,
    open: bool,
    action: &mut Option<EndpointsAction>,
) {
    let schemes: Vec<&str> = host.schemes.iter().map(String::as_str).collect();
    let title = if schemes.is_empty() {
        host.host.clone()
    } else {
        format!("{} ({})", host.host, schemes.join(", "))
    };
    CollapsingHeader::new(format!(
        "{title} · {}",
        count(host.paths.len() + host.more_paths, "path")
    ))
    .id_salt(("map-host", id, package, &host.host))
    .default_open(open)
    .show(ui, |ui| {
        if ui.button("Show this host's flows").clicked() {
            *action = Some(EndpointsAction::Filter(filter_query(
                package,
                Some(&host.host),
                None,
                None,
            )));
        }
        for path in host.paths.iter().take(DRAWN_TEMPLATES) {
            path_ui(ui, package, &host.host, path, action);
        }
        let hidden = host.paths.len().saturating_sub(DRAWN_TEMPLATES) + host.more_paths;
        if hidden > 0 {
            muted(
                ui,
                format!("{hidden} more not shown here (the list and the Markdown have them)"),
            );
        }
    });
}

/// One template and its methods.
fn path_ui(
    ui: &mut Ui,
    package: &str,
    host: &str,
    path: &PathNode,
    action: &mut Option<EndpointsAction>,
) {
    ui.add(Label::new(RichText::new(truncate(&path.template, TEMPLATE_SHOWN)).monospace()).wrap());
    for m in &path.methods {
        ui.horizontal_wrapped(|ui| {
            ui.add_space(12.0);
            if ui
                .button(format!("{} · {}", m.method, m.count))
                .on_hover_text("Show these flows in the Flows view")
                .clicked()
            {
                *action = Some(EndpointsAction::Filter(filter_query(
                    package,
                    Some(host),
                    Some(&m.method),
                    Some(&path.template),
                )));
            }
            let facts = facts_line(m);
            if !facts.is_empty() {
                muted(ui, facts);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use crate::panels::traffic::{TrafficMode, TrafficView};
    use crate::pickers::Pick;
    use aemu_core::{
        Command, DeviceKind, FlowId, FlowStore, NewFlow, OffsetDateTime, Protocol, ProxyCommand,
        StoreLimits, Transport,
    };
    use std::sync::Arc;

    fn begin(
        s: &FlowStore,
        device: &str,
        conn: u64,
        method: &str,
        host: &str,
        path: &str,
    ) -> FlowId {
        s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                device: device.into(),
                conn,
                method: method.into(),
                scheme: "https".into(),
                host: host.into(),
                path: path.into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        )
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Arc<FlowStore>,
    }

    /// Flows of `com.a` (two GETs and a POST on one template, another host)
    /// on device `d`, and one of `com.e` on device `e`.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(FlowStore::new(
            dir.path().join("spill"),
            StoreLimits::default(),
        ));
        begin(&store, "d", 1, "GET", "api.test", "/users/1?x=1");
        begin(&store, "d", 1, "GET", "api.test", "/users/2");
        begin(&store, "d", 1, "POST", "api.test", "/users/3");
        begin(&store, "d", 1, "GET", "cdn.test", "/logo.png");
        begin(&store, "e", 2, "GET", "e.test", "/");
        store.set_package_for_conn("d", 1, "com.a".into());
        store.set_package_for_conn("e", 2, "com.e".into());
        Fixture { _dir: dir, store }
    }

    fn tab(f: &Fixture) -> TrafficView {
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&f.store), 1);
        v.pull(&f.store, 1);
        v.set_mode(TrafficMode::Map);
        v
    }

    fn pass(
        ctx: &egui::Context,
        v: &mut TrafficView,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Option<Pick>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let mut pick = None;
        let input = table::testing::input((1400.0, 900.0), events);
        let mut output = ctx.run_ui(input, |ui| {
            v.ui(ui, "d", DeviceKind::Research, &mut pick, &mut out)
        });
        output.textures_delta.clear();
        let texts = output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect();
        (out, pick, texts)
    }

    fn texts_of(v: &mut TrafficView) -> Vec<String> {
        let ctx = egui::Context::default();
        pass(&ctx, v, vec![]);
        pass(&ctx, v, vec![]).2.into_iter().map(|t| t.0).collect()
    }

    fn click(v: &mut TrafficView, label: &str) -> (Vec<Command>, Option<Pick>) {
        let ctx = egui::Context::default();
        pass(&ctx, v, vec![]);
        let (_, _, texts) = pass(&ctx, v, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let (mut out, mut pick, _) = pass(&ctx, v, down);
        let (more, later, _) = pass(&ctx, v, up);
        out.extend(more);
        pick = pick.or(later);
        (out, pick)
    }

    #[test]
    fn click_on_a_method_sets_the_filter() {
        let f = fixture();
        let mut v = tab(&f);
        let texts = texts_of(&mut v);
        assert!(texts.iter().any(|t| t == "/users/{id}"), "{texts:?}");
        assert!(texts.iter().any(|t| t.starts_with("com.a")), "{texts:?}");
        assert!(
            !texts.iter().any(|t| t.contains("e.test")),
            "device e left out: {texts:?}"
        );
        click(&mut v, "GET · 2");
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert_eq!(
            v.query_text(),
            "package:com.a host:api.test method:GET path:/users/"
        );
        assert_eq!(v.visible("d").len(), 2);
        // The filters as the view makes them.
        assert_eq!(
            filter_query("com.a", Some("h.test"), None, None),
            "package:com.a host:h.test"
        );
        assert_eq!(
            filter_query("my app", Some("h.test"), Some("GET"), Some("/{id}")),
            "package:\"my app\" host:h.test method:GET"
        );
        assert_eq!(path_prefix("/a/b"), Some("/a/b"));
        assert_eq!(path_prefix("/a/{id}/c"), Some("/a/"));
        assert_eq!(path_prefix("/{id}"), None);
    }

    #[test]
    fn empty_names_add_no_filter_token() {
        assert_eq!(
            filter_query("", Some(""), Some(""), Some("/a/{id}")),
            "path:/a/"
        );
        assert_eq!(filter_query("com.a", Some(""), None, None), "package:com.a");
        assert_eq!(filter_query("", None, None, None), "");
    }

    #[test]
    fn copy_list_copies_text() {
        let f = fixture();
        let mut v = tab(&f);
        let (out, pick) = click(&mut v, COPY_LIST);
        assert!(out.is_empty() && pick.is_none(), "{out:?}");
        let text = v.take_copy().expect("copied");
        assert!(text.starts_with("com.a\n  api.test (https)\n"), "{text}");
        assert!(text.contains("GET /users/{id}  2 flows"), "{text}");
        assert!(text.contains("POST /users/{id}  1 flow"), "{text}");
        assert!(!text.contains("e.test"), "{text}");
        assert!(v.action_line().is_some_and(|(ok, _)| ok));
    }

    #[test]
    fn save_markdown_opens_a_picker() {
        let f = fixture();
        let mut v = tab(&f);
        let (out, pick) = click(&mut v, SAVE_MARKDOWN);
        assert!(out.is_empty(), "{out:?}");
        let pick = pick.expect("a picker");
        assert_eq!(
            pick,
            Pick::SaveEndpoints {
                epoch: 1,
                device: Some("d".into())
            }
        );
        assert!(pick.is_traffic());
        let cmds = crate::pickers::commands_for("d", &pick, vec!["/tmp/m.md".into()]);
        assert!(
            matches!(
                cmds.as_slice(),
                [Command::Proxy(ProxyCommand::ExportEndpoints { epoch: 1, device: Some(d), dest })]
                    if d == "d" && dest == &std::path::PathBuf::from("/tmp/m.md")
            ),
            "{cmds:?}"
        );
        v.after_pick(&pick, true, None);
        v.on_event(
            "d",
            &aemu_core::Event::Saved {
                what: aemu_core::SAVED_ENDPOINTS.into(),
                path: "/tmp/m.md".into(),
            },
        );
        let (ok, line) = v.action_line().expect("said");
        assert!(ok && line.contains("Endpoint map"), "{line}");
    }

    #[test]
    fn map_is_rebuilt_at_most_once_a_second() {
        let mut view = EndpointsView::default();
        let t0 = std::time::Instant::now();
        let scope = ("d".to_owned(), false);
        let mut builds = 0;
        let build = |n: &mut i32| {
            *n += 1;
            aemu_core::EndpointMap::default()
        };
        let (_, stale) = view.map(t0, scope.clone(), 1, || build(&mut builds));
        assert!(!stale);
        // Data changed 100 ms later: the old map stays, a repaint is due.
        let (_, stale) = view.map(
            t0 + std::time::Duration::from_millis(100),
            scope.clone(),
            2,
            || build(&mut builds),
        );
        assert!(stale);
        let (_, stale) = view.map(
            t0 + std::time::Duration::from_millis(500),
            scope.clone(),
            2,
            || build(&mut builds),
        );
        assert!(stale);
        assert_eq!(builds, 1);
        let (_, stale) = view.map(
            t0 + std::time::Duration::from_millis(1100),
            scope.clone(),
            2,
            || build(&mut builds),
        );
        assert!(!stale);
        assert_eq!(builds, 2);
        // The same data again: no build.
        view.map(
            t0 + std::time::Duration::from_secs(5),
            scope.clone(),
            2,
            || build(&mut builds),
        );
        assert_eq!(builds, 2);
        // Another scope is built at once.
        view.map(
            t0 + std::time::Duration::from_millis(5100),
            ("d".to_owned(), true),
            2,
            || build(&mut builds),
        );
        view.map(
            t0 + std::time::Duration::from_millis(5200),
            ("e".to_owned(), true),
            2,
            || build(&mut builds),
        );
        assert_eq!(builds, 4);
    }
}
