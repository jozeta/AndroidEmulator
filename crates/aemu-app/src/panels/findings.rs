//! The Traffic tab's Findings view: the passive findings of the traffic
//! shown, grouped by kind and then by app, with counts and the severity as
//! a word (and a colour). Clicking an app shows its flows of that kind in
//! the Flows view (`finding:<kind> package:=<app>`); "Save report…" writes
//! the Markdown report (`ProxyCommand::ExportFindings`). Under the kinds,
//! a Technologies table lists each app's hosts with the technologies seen
//! (name, version, category), sorted by host or by category; clicking a
//! host shows its flows (`host:<host> package:=<app>`).
//!
//! Findings hold no matched text: the view shows kinds, apps and counts
//! only. App names came from the device and are drawn cut and made plain.
//!
//! M7 F10: each kind shows its MASVS category and MASTG tests, and its
//! endpoints (host and path template, collapsed) each offer "Not an
//! issue…" (`super::assessment`); a suppressed endpoint's flows leave the
//! counts unless "Show suppressed" is on.

use super::assessment::{
    SuppressAction, SuppressCtx, suppress_control, suppress_header, tag_label,
};
use super::marks::{TextMarks, marked_job};
use super::traffic_filters as filt;
use crate::widgets::{muted, truncate};
use aemu_core::{
    FindingKind, FindingsSnapshot, FlowSummary, Highlighter, MasvsSource, Severity, SuppressKey,
    TechRow, masvs_for, sanitize_line, technology_rows,
};
use egui::{Button, CollapsingHeader, Label, RichText, Ui};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The view's button that saves the report.
pub const SAVE_REPORT: &str = "Save report…";
/// Under the buttons: what the checks are, and that no value is shown.
pub const ABOUT_LINE: &str = "Passive checks of completed flows: nothing is sent or changed, and no matched value is shown or saved.";
/// What clicking an app does (said, not only on hover).
pub const CLICK_HINT: &str = "Click an app to see its flows in the Flows view.";
/// Nothing found (yet).
pub const EMPTY_LINE: &str = "No findings yet. Flows are checked as they complete.";
/// Why "Save report…" is off.
pub const NOTHING_TO_REPORT: &str = "No findings to report yet";
/// Characters of an app name shown at most.
const APP_CHARS: usize = 120;
/// Endpoints listed per kind at most (the most flows first).
pub const ENDPOINTS_SHOWN: usize = 50;
/// Characters of an endpoint shown at most.
const ENDPOINT_CHARS: usize = 200;

/// One endpoint (host and path template) of a kind: what "Not an issue…"
/// records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointCount {
    pub key: SuppressKey,
    /// The host and path template, plain.
    pub label: String,
    pub flows: usize,
}

/// One app's flows of a kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppCount {
    /// The app (inferred; `unknown` when not known), plain text.
    pub app: String,
    /// Its package label as the filter takes it (as recorded).
    pub package: String,
    pub flows: usize,
    /// The most severe finding of the kind among them.
    pub severity: Severity,
}

/// One kind of finding in the traffic shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KindCount {
    pub kind: FindingKind,
    /// The least and most severe finding of this kind.
    pub lo: Severity,
    pub hi: Severity,
    pub flows: usize,
    /// The apps, most flows first.
    pub apps: Vec<AppCount>,
    /// The endpoints, most flows first (at most [`ENDPOINTS_SHOWN`]).
    pub endpoints: Vec<EndpointCount>,
    /// Endpoints past [`ENDPOINTS_SHOWN`].
    pub more_endpoints: usize,
}

/// The findings of `snap` on `rows` (of `device`, or every device),
/// grouped by kind (most severe first) and then by app (most flows first).
/// Callers check that `snap` is of the store the rows came from.
#[cfg(test)]
pub fn group(
    snap: &FindingsSnapshot,
    rows: &[FlowSummary],
    device: Option<&str>,
) -> Vec<KindCount> {
    group_where(
        snap,
        rows,
        &|r| device.is_none_or(|d| r.device == d),
        &|_| false,
    )
}

/// The findings of `snap` on the rows `keep` takes, grouped as by [`group`];
/// a flow's finding of a kind whose endpoint `hide` hides (suppressed) is
/// left out.
pub fn group_where(
    snap: &FindingsSnapshot,
    rows: &[FlowSummary],
    keep: &dyn Fn(&FlowSummary) -> bool,
    hide: &dyn Fn(&SuppressKey) -> bool,
) -> Vec<KindCount> {
    let mut kinds: BTreeMap<FindingKind, BTreeMap<String, (usize, Severity)>> = BTreeMap::new();
    let mut ranges: BTreeMap<FindingKind, (Severity, Severity)> = BTreeMap::new();
    let mut endpoints: BTreeMap<FindingKind, BTreeMap<SuppressKey, usize>> = BTreeMap::new();
    for r in rows {
        if !keep(r) {
            continue;
        }
        let Some(list) = snap.by_flow.get(&r.id) else {
            continue;
        };
        for kind in FindingKind::ALL {
            // Technologies have their own section, never a kind group.
            if kind == FindingKind::Technology {
                continue;
            }
            let Some(worst) = list
                .iter()
                .filter(|f| f.kind == kind)
                .map(|f| f.severity())
                .max()
            else {
                continue;
            };
            let key = SuppressKey::finding(kind, &r.host, &r.path);
            if hide(&key) {
                continue;
            }
            *endpoints.entry(kind).or_default().entry(key).or_default() += 1;
            let least = list
                .iter()
                .filter(|f| f.kind == kind)
                .map(|f| f.severity())
                .min()
                .unwrap_or(worst);
            let app = kinds
                .entry(kind)
                .or_default()
                .entry(r.package_label().to_owned())
                .or_insert((0, worst));
            app.0 += 1;
            app.1 = app.1.max(worst);
            let range = ranges.entry(kind).or_insert((least, worst));
            *range = (range.0.min(least), range.1.max(worst));
        }
    }
    let mut out: Vec<KindCount> = kinds
        .into_iter()
        .map(|(kind, apps)| {
            let (lo, hi) = ranges
                .get(&kind)
                .copied()
                .unwrap_or((kind.severity(), kind.severity()));
            let mut apps: Vec<AppCount> = apps
                .into_iter()
                .map(|(package, (flows, severity))| AppCount {
                    app: sanitize_line(&truncate(&package, APP_CHARS), false),
                    package,
                    flows,
                    severity,
                })
                .collect();
            apps.sort_by(|a, b| b.flows.cmp(&a.flows).then_with(|| a.app.cmp(&b.app)));
            let mut ends: Vec<EndpointCount> = endpoints
                .remove(&kind)
                .unwrap_or_default()
                .into_iter()
                .map(|(key, flows)| EndpointCount {
                    label: endpoint_label(&key),
                    key,
                    flows,
                })
                .collect();
            ends.sort_by(|a, b| b.flows.cmp(&a.flows).then_with(|| a.label.cmp(&b.label)));
            let more_endpoints = ends.len().saturating_sub(ENDPOINTS_SHOWN);
            ends.truncate(ENDPOINTS_SHOWN);
            KindCount {
                kind,
                lo,
                hi,
                flows: apps.iter().map(|a| a.flows).sum(),
                apps,
                endpoints: ends,
                more_endpoints,
            }
        })
        .collect();
    out.sort_by_key(|k| (std::cmp::Reverse(k.hi), k.kind));
    out
}

/// An endpoint's host and path template, plain and cut.
fn endpoint_label(key: &SuppressKey) -> String {
    match key {
        SuppressKey::Finding { host, path, .. } => {
            sanitize_line(&truncate(&format!("{host}{path}"), ENDPOINT_CHARS), false)
        }
        _ => String::new(),
    }
}

/// The Flows filter for an app's flows of `kind`.
pub fn filter_query(kind: FindingKind, package: &str) -> String {
    format!("finding:{} {}", kind.id(), filt::package_token(package))
}

/// The Flows filter for an app's flows to `host`.
pub fn tech_filter_query(host: &str, package: &str) -> String {
    format!(
        "{} {}",
        filt::token(false, "host", host),
        filt::package_token(package)
    )
}

/// The Technologies section's heading.
pub const TECHNOLOGIES: &str = "Technologies";
/// What clicking a host does.
pub const TECH_HINT: &str = "Click a host to see its flows in the Flows view.";
/// Characters of a host shown at most.
const HOST_CHARS: usize = 120;

/// One app's technology rows, in the order shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TechApp {
    /// The app, plain text.
    pub app: String,
    /// Its package label as the filter takes it (as recorded).
    pub package: String,
    pub rows: Vec<TechRow>,
}

/// `rows` grouped by app (in app order), each app's rows by host (then
/// category and name) or, with `by_category`, by category (then host and
/// name).
pub fn tech_by_app(rows: &[TechRow], by_category: bool) -> Vec<TechApp> {
    let mut apps: BTreeMap<&str, Vec<TechRow>> = BTreeMap::new();
    for r in rows {
        apps.entry(r.package.as_str()).or_default().push(r.clone());
    }
    apps.into_iter()
        .map(|(package, mut rows)| {
            if by_category {
                rows.sort_by(|a, b| {
                    (a.category, &a.host, a.name).cmp(&(b.category, &b.host, b.name))
                });
            } else {
                rows.sort_by(|a, b| {
                    (&a.host, a.category, a.name).cmp(&(&b.host, b.category, b.name))
                });
            }
            TechApp {
                app: sanitize_line(&truncate(package, APP_CHARS), false),
                package: package.to_owned(),
                rows,
            }
        })
        .collect()
}

/// A row's technology in words: its name and the version when seen.
#[cfg(test)]
pub fn tech_label(r: &TechRow) -> String {
    tech_label_parts(r).0
}

/// [`tech_label`] with the range of the version in it: the only part that
/// came from the traffic (the name is from our own table).
pub fn tech_label_parts(r: &TechRow) -> (String, Option<std::ops::Range<usize>>) {
    match &r.version {
        Some(v) => {
            let name = sanitize_line(r.name, false);
            let version = sanitize_line(v, false);
            let start = name.len() + 1;
            let part = (!version.is_empty()).then(|| start..start + version.len());
            (format!("{name} {version}"), part)
        }
        None => (r.name.to_owned(), None),
    }
}

/// The severity in words: one word, or "Info to High".
pub fn severity_text(lo: Severity, hi: Severity) -> String {
    if lo == hi {
        hi.label().to_owned()
    } else {
        format!("{} to {}", lo.label(), hi.label())
    }
}

fn flows(n: usize) -> String {
    format!("{n} {}", if n == 1 { "flow" } else { "flows" })
}

/// The findings of one scope as the Findings tab's badge and the view's
/// line count them: each finding of Low severity and above by its
/// severity, Info apart, and the flows with one of Low or above.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FindingsCount {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    /// Info findings (technologies included): never in the total.
    pub info: usize,
    /// The flows with a finding of Low severity or above.
    pub flows: usize,
}

impl FindingsCount {
    /// The findings of Low severity and above.
    pub fn total(self) -> usize {
        self.high + self.medium + self.low
    }

    /// Counts the findings of `snap` on `rows`.
    pub fn of<'a>(
        snap: &FindingsSnapshot,
        rows: impl IntoIterator<Item = &'a FlowSummary>,
    ) -> FindingsCount {
        let mut count = FindingsCount::default();
        for r in rows {
            let mut flagged = false;
            for f in snap.by_flow.get(&r.id).map_or(&[][..], Vec::as_slice) {
                match f.severity() {
                    Severity::High => count.high += 1,
                    Severity::Medium => count.medium += 1,
                    Severity::Low => count.low += 1,
                    Severity::Info => {
                        count.info += 1;
                        continue;
                    }
                }
                flagged = true;
            }
            count.flows += usize::from(flagged);
        }
        count
    }
}

/// The line over the groups: how many findings of Low severity and above
/// (the number on the tab's badge) in how many flows, the Info findings
/// apart, the kinds, and whether some flows are still being checked.
pub fn status_line(groups: &[KindCount], count: FindingsCount, pending: usize) -> String {
    let found = if groups.is_empty() {
        "No findings".to_owned()
    } else {
        let n = count.total();
        let mut line = if n == 0 {
            "No findings of Low severity or above".to_owned()
        } else {
            format!(
                "{n} {} in {}",
                if n == 1 { "finding" } else { "findings" },
                flows(count.flows)
            )
        };
        if count.info > 0 {
            line.push_str(&format!(" + {} info", count.info));
        }
        format!(
            "{line}, {} {}",
            groups.len(),
            if groups.len() == 1 { "kind" } else { "kinds" }
        )
    };
    if pending > 0 {
        format!("{found} · still checking {}…", flows(pending))
    } else {
        found
    }
}

/// A muted line that wraps.
fn note(ui: &mut Ui, text: &str) {
    let color = crate::theme::palette_of(ui).muted;
    ui.add(Label::new(RichText::new(text).color(color)).wrap());
}

/// The colour that goes with a severity (always next to its word).
fn severity_color(s: Severity, p: &crate::theme::Palette) -> egui::Color32 {
    match s {
        Severity::High => p.bad_text,
        Severity::Medium => p.warn_text,
        Severity::Low => p.text,
        Severity::Info => p.muted,
    }
}

/// What the view asks of the tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingsAction {
    /// Show the Flows view with this filter.
    Filter(String),
    /// Ask where to save the report.
    SaveReport,
}

/// What the grouping was made for: the snapshot (epoch, version), the
/// rows' version, whether every device was in scope, the Flows filter (a
/// number that changes whenever the filter or what it matches does) and
/// the suppressions (`SuppressCtx::version`).
type GroupsKey = (u64, u64, u64, bool, u64, (usize, bool, bool));

/// The grouping as last made, and for which snapshot, rows and scope.
#[derive(Debug)]
pub struct FindingsView {
    cache: Option<(GroupsKey, (Vec<KindCount>, FindingsCount))>,
    /// The technologies of the same flows as the cached groups.
    tech: Vec<TechRow>,
    /// The Technologies table is sorted by category (else by host).
    tech_by_category: bool,
    /// The highlight words that mark what came from the traffic (the
    /// technologies' versions); the app's own titles and advice never are.
    pub highlighter: Arc<Highlighter>,
    marks: TextMarks,
    /// The workspace's suppressions (set by the window each pass).
    pub suppress: SuppressCtx,
    /// What the view's "Not an issue…" controls asked for.
    actions: Vec<SuppressAction>,
}

impl Default for FindingsView {
    fn default() -> Self {
        FindingsView {
            cache: None,
            tech: Vec::new(),
            tech_by_category: false,
            highlighter: Arc::new(Highlighter::empty()),
            marks: TextMarks::default(),
            suppress: SuppressCtx::default(),
            actions: Vec::new(),
        }
    }
}

/// `text` in `color`, the highlight words marked inside `parts` only (the
/// ranges that came from the traffic).
fn marked(
    ui: &Ui,
    (hl, marks): (&Highlighter, &mut TextMarks),
    text: &str,
    parts: &[std::ops::Range<usize>],
    color: egui::Color32,
) -> egui::WidgetText {
    let found = marks.of_parts(hl, text, parts);
    if found.is_empty() {
        return RichText::new(text).color(color).into();
    }
    let font = egui::TextStyle::Body.resolve(ui.style());
    marked_job(text, &found, hl, &font, color).into()
}

impl FindingsView {
    /// Whether the Technologies table is sorted by category (kept per
    /// device).
    pub fn by_category(&self) -> bool {
        self.tech_by_category
    }

    pub fn set_by_category(&mut self, on: bool) {
        self.tech_by_category = on;
    }

    /// What the "Not an issue…" controls asked for since last taken.
    pub fn take_actions(&mut self) -> Vec<SuppressAction> {
        std::mem::take(&mut self.actions)
    }

    /// The groups for `snap` on the `rows` of `device` (or every device)
    /// that the Flows filter `filter` keeps; made again only when the
    /// snapshot (`version`), the rows (`rows_version`), the scope or the
    /// filter (its key) changed.
    pub fn groups(
        &mut self,
        snap: &FindingsSnapshot,
        rows: &[FlowSummary],
        rows_version: u64,
        device: Option<&str>,
        filter: (u64, &dyn Fn(&FlowSummary) -> bool),
    ) -> (Vec<KindCount>, FindingsCount) {
        let (filter_key, matches) = filter;
        let key = (
            snap.epoch,
            snap.version,
            rows_version,
            device.is_none(),
            filter_key,
            self.suppress.version(),
        );
        if let Some((k, v)) = &self.cache
            && *k == key
        {
            return v.clone();
        }
        let keep = |r: &FlowSummary| device.is_none_or(|d| r.device == d) && matches(r);
        let cx = &self.suppress;
        let groups = group_where(snap, rows, &keep, &|k| cx.hides(k));
        let with = FindingsCount::of(snap, rows.iter().filter(|r| keep(r)));
        self.tech = technology_rows(snap, rows.iter().filter(|r| keep(r)));
        self.cache = Some((key, (groups.clone(), with)));
        (groups, with)
    }

    /// The view. `every_device` is the tab's scope switch.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        groups: &[KindCount],
        count: FindingsCount,
        pending: usize,
        every_device: &mut bool,
    ) -> Option<FindingsAction> {
        let mut action = None;
        let p = crate::theme::palette_of(ui);
        ui.horizontal_wrapped(|ui| {
            let save = ui.add_enabled(!groups.is_empty(), Button::new(SAVE_REPORT));
            if groups.is_empty() {
                save.on_disabled_hover_text(NOTHING_TO_REPORT);
            } else if save
                .on_hover_text("Save these findings as a Markdown report (no values, masked URLs)")
                .clicked()
            {
                action = Some(FindingsAction::SaveReport);
            }
            ui.checkbox(every_device, "All devices")
                .on_hover_text("Findings of every device's flows, not only this device's");
        });
        muted(ui, status_line(groups, count, pending));
        note(ui, ABOUT_LINE);
        suppress_header(ui, &self.suppress, &mut self.actions);
        if groups.is_empty() {
            ui.add_space(8.0);
            ui.label(EMPTY_LINE);
            return action;
        }
        note(ui, CLICK_HINT);
        ui.add_space(4.0);
        let tech = &self.tech;
        let by_category = &mut self.tech_by_category;
        let hl = &*self.highlighter;
        let marks = &mut self.marks;
        let suppress = &self.suppress;
        let actions = &mut self.actions;
        egui::ScrollArea::vertical()
            .id_salt(("findings-view", id))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for g in groups {
                    let severity = severity_text(g.lo, g.hi);
                    let font = egui::TextStyle::Body.resolve(ui.style());
                    // The kind's title: the app's words, never marked.
                    let mut title = egui::text::LayoutJob::default();
                    title.append(
                        g.kind.title(),
                        0.0,
                        egui::TextFormat::simple(font.clone(), p.text),
                    );
                    title.append(" · ", 0.0, egui::TextFormat::simple(font.clone(), p.muted));
                    title.append(
                        &severity,
                        0.0,
                        egui::TextFormat::simple(font.clone(), severity_color(g.hi, &p)),
                    );
                    title.append(
                        &format!(" · {}", flows(g.flows)),
                        0.0,
                        egui::TextFormat::simple(font, p.muted),
                    );
                    CollapsingHeader::new(title)
                        .id_salt(("finding-kind", id, g.kind.id()))
                        .default_open(true)
                        .show(ui, |ui| {
                            tag_label(ui, masvs_for(MasvsSource::Finding(g.kind)));
                            let advice = RichText::new(g.kind.advice()).color(p.muted);
                            ui.add(Label::new(advice).wrap());
                            for a in &g.apps {
                                ui.horizontal(|ui| {
                                    let label = format!("{} · {}", a.app, flows(a.flows));
                                    if ui
                                        .button(label)
                                        .on_hover_text("Show these flows in the Flows view")
                                        .clicked()
                                    {
                                        action = Some(FindingsAction::Filter(filter_query(
                                            g.kind, &a.package,
                                        )));
                                    }
                                    if g.lo != g.hi {
                                        ui.label(
                                            RichText::new(a.severity.label())
                                                .color(severity_color(a.severity, &p)),
                                        );
                                    }
                                });
                            }
                            endpoints_ui(ui, id, g, suppress, actions);
                        });
                }
                if !tech.is_empty()
                    && let Some(a) = technologies_ui(ui, id, tech, by_category, (hl, marks))
                {
                    action = Some(a);
                }
            });
        action
    }
}

/// A kind's endpoints, collapsed: each with its flows and "Not an issue…"
/// (or, shown suppressed, its mark and reason).
fn endpoints_ui(
    ui: &mut Ui,
    id: &str,
    g: &KindCount,
    suppress: &SuppressCtx,
    actions: &mut Vec<SuppressAction>,
) {
    if g.endpoints.is_empty() {
        return;
    }
    let total = g.endpoints.len() + g.more_endpoints;
    CollapsingHeader::new(format!("Endpoints ({total})"))
        .id_salt(("finding-endpoints", id, g.kind.id()))
        .default_open(false)
        .show(ui, |ui| {
            for e in &g.endpoints {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&e.label).monospace());
                    muted(ui, flows(e.flows));
                    let what = format!("{} on {}", g.kind.title(), e.label);
                    suppress_control(ui, suppress, &e.key, &what, actions);
                });
            }
            if g.more_endpoints > 0 {
                muted(ui, format!("and {} more endpoints", g.more_endpoints));
            }
        });
}

/// The Technologies section: per app, a table of host, technology and
/// category; a host click filters the Flows view to it.
fn technologies_ui(
    ui: &mut Ui,
    id: &str,
    tech: &[TechRow],
    by_category: &mut bool,
    (hl, marks): (&Highlighter, &mut TextMarks),
) -> Option<FindingsAction> {
    let mut action = None;
    let hosts = tech
        .iter()
        .map(|r| (&r.package, &r.host))
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let title = format!(
        "{TECHNOLOGIES} · {hosts} {}",
        if hosts == 1 { "host" } else { "hosts" }
    );
    ui.add_space(6.0);
    CollapsingHeader::new(title)
        .id_salt(("findings-tech", id))
        .default_open(true)
        .show(ui, |ui| {
            note(ui, TECH_HINT);
            ui.horizontal_wrapped(|ui| {
                muted(ui, "Sort by".to_owned());
                ui.selectable_value(by_category, false, "Host");
                ui.selectable_value(by_category, true, "Category");
            });
            for app in tech_by_app(tech, *by_category) {
                ui.add_space(4.0);
                ui.label(RichText::new(&app.app).strong());
                egui::Grid::new(("findings-tech-grid", id, &app.package))
                    .striped(true)
                    .num_columns(3)
                    .show(ui, |ui| {
                        for r in &app.rows {
                            let host = sanitize_line(&truncate(&r.host, HOST_CHARS), false);
                            if ui
                                .button(host)
                                .on_hover_text("Show this host's flows in the Flows view")
                                .clicked()
                            {
                                action = Some(FindingsAction::Filter(tech_filter_query(
                                    &r.host,
                                    &app.package,
                                )));
                            }
                            let text = ui.visuals().text_color();
                            // Only the version came from the traffic.
                            let (shown, version) = tech_label_parts(r);
                            let parts = version.as_slice();
                            let label = marked(ui, (hl, &mut *marks), &shown, parts, text);
                            ui.label(label).on_hover_text(r.evidence);
                            muted(ui, r.category.label().to_owned());
                            ui.end_row();
                        }
                    });
            }
        });
    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use crate::panels::traffic::{TrafficMode, TrafficView};
    use crate::pickers::Pick;
    use aemu_core::{
        Command, DeviceKind, Finding, FlowId, FlowStore, NewFlow, OffsetDateTime, Protocol,
        ProxyCommand, Side, StoreLimits, TechCategory, Transport, Where,
    };
    use std::collections::HashMap;
    use std::sync::Arc;

    fn finding(kind: FindingKind, rule: &'static str, at: Where) -> Finding {
        Finding {
            kind,
            side: Side::Response,
            at,
            rule,
        }
    }

    fn begin(s: &FlowStore, device: &str, conn: u64, host: &str) -> FlowId {
        s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                device: device.into(),
                conn,
                method: "GET".into(),
                scheme: "https".into(),
                host: host.into(),
                path: "/x".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        )
    }

    /// A store with flows of two apps on device `d` and one on `e`, and
    /// findings on them: two kinds on `com.a`, one on `com.b`.
    struct Fixture {
        _dir: tempfile::TempDir,
        store: Arc<FlowStore>,
        snap: FindingsSnapshot,
        rows: Vec<FlowSummary>,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(FlowStore::new(
            dir.path().join("spill"),
            StoreLimits::default(),
        ));
        let a1 = begin(&store, "d", 1, "a1.test");
        let a2 = begin(&store, "d", 1, "a2.test");
        let b1 = begin(&store, "d", 2, "b1.test");
        let e1 = begin(&store, "e", 1, "e1.test");
        // Apps as the uid map names them.
        store.set_package_for_conn("d", 1, "com.a".into());
        store.set_package_for_conn("d", 2, "com.b".into());
        store.set_package_for_conn("e", 1, "com.e".into());
        let rows = store.summaries_since(0, 100).rows;
        let cleartext = finding(FindingKind::Cleartext, "cleartext", Where::Url);
        let secret = finding(FindingKind::Secret, "aws-access-key", Where::Body);
        let info_secret = finding(FindingKind::Secret, "jwt", Where::Body);
        let snap = FindingsSnapshot {
            epoch: 1,
            version: 3,
            by_flow: HashMap::from([
                (a1, vec![secret.clone(), cleartext.clone()]),
                (a2, vec![cleartext.clone()]),
                (b1, vec![info_secret]),
                (e1, vec![cleartext]),
            ]),
            tech: HashMap::new(),
            pending: 2,
        };
        Fixture {
            _dir: dir,
            store,
            snap,
            rows,
        }
    }

    #[test]
    fn findings_view_groups_by_kind_then_app() {
        let f = fixture();
        let groups = group(&f.snap, &f.rows, Some("d"));
        let kinds: Vec<FindingKind> = groups.iter().map(|g| g.kind).collect();
        assert_eq!(
            kinds,
            [FindingKind::Secret, FindingKind::Cleartext],
            "most severe first"
        );
        let secret = &groups[0];
        assert_eq!(
            (secret.lo, secret.hi, secret.flows),
            (Severity::Info, Severity::High, 2)
        );
        let apps: Vec<(&str, usize, Severity)> = secret
            .apps
            .iter()
            .map(|a| (a.app.as_str(), a.flows, a.severity))
            .collect();
        assert_eq!(
            apps,
            [("com.a", 1, Severity::High), ("com.b", 1, Severity::Info)]
        );
        let cleartext = &groups[1];
        assert_eq!(cleartext.flows, 2);
        assert_eq!(cleartext.apps.len(), 1, "device e left out");
        assert_eq!(
            (cleartext.apps[0].app.as_str(), cleartext.apps[0].flows),
            ("com.a", 2)
        );
        // Every device.
        let all = group(&f.snap, &f.rows, None);
        assert_eq!(all[1].flows, 3);
        assert_eq!(all[1].apps[1].app, "com.e");
        // The view draws them in that order, with counts.
        let mut v = FindingsView::default();
        let (groups, with) = v.groups(&f.snap, &f.rows, 1, Some("d"), (0, &|_| true));
        assert_eq!(
            with,
            FindingsCount {
                high: 1,
                medium: 2,
                low: 0,
                info: 1,
                flows: 2
            }
        );
        let texts = draw(&mut v, &groups, with, 2);
        let at = |t: &str| {
            texts
                .iter()
                .position(|x| x.contains(t))
                .unwrap_or_else(|| panic!("{t} in {texts:?}"))
        };
        assert!(at("Secret or personal data") < at("Cleartext HTTP"));
        assert!(at("com.a · 2 flows") > at("Cleartext HTTP"));
        assert!(texts.iter().any(|t| t == "com.b · 1 flow"), "{texts:?}");
        assert!(texts.iter().any(|t| t == CLICK_HINT));
        assert!(
            texts
                .iter()
                .any(|t| t == "3 findings in 2 flows + 1 info, 2 kinds · still checking 2 flows…"),
            "{texts:?}"
        );
    }

    #[test]
    fn severity_shown_as_text() {
        let f = fixture();
        let groups = group(&f.snap, &f.rows, Some("d"));
        let texts = draw(
            &mut FindingsView::default(),
            &groups,
            FindingsCount::default(),
            0,
        );
        let joined = texts.join("\n");
        // The header carries the words, not only a colour.
        assert!(
            joined.contains("Secret or personal data · Info to High · 2 flows"),
            "{joined}"
        );
        assert!(
            joined.contains("Cleartext HTTP · Medium · 2 flows"),
            "{joined}"
        );
        // A mixed kind says each app's severity in words too.
        assert!(texts.iter().any(|t| t == "High"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Info"), "{texts:?}");
        assert_eq!(severity_text(Severity::Low, Severity::Low), "Low");
        // An empty view says so.
        let texts = draw(
            &mut FindingsView::default(),
            &[],
            FindingsCount::default(),
            0,
        );
        assert!(texts.iter().any(|t| t == EMPTY_LINE), "{texts:?}");
    }

    /// A Traffic tab on the fixture's store, showing the Findings view.
    fn tab(f: &Fixture) -> TrafficView {
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&f.store), 1);
        v.pull(&f.store, 1);
        v.set_findings(Arc::new(f.snap.clone()));
        v.set_mode(TrafficMode::Findings);
        v
    }

    /// The tab's second pass (the first lays it out).
    fn two_passes(v: &mut TrafficView) -> (Vec<Command>, Option<Pick>, Vec<(String, egui::Rect)>) {
        let ctx = egui::Context::default();
        pass(&ctx, v, vec![]);
        pass(&ctx, v, vec![])
    }

    /// One pass of the tab: its commands, the picker it asked for and the
    /// texts drawn (with where).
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

    /// Clicks the text `label`; the commands sent and the picker asked for.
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
    fn click_filters_flows() {
        let f = fixture();
        let mut v = tab(&f);
        let (out, pick) = click(&mut v, "com.a · 2 flows");
        assert!(pick.is_none());
        assert!(
            out.iter()
                .all(|c| !matches!(c, Command::Proxy(ProxyCommand::ExportFindings { .. }))),
            "{out:?}"
        );
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert_eq!(v.query_text(), "finding:cleartext package:=com.a");
        assert_eq!(
            filter_query(FindingKind::TokenInUrl, "com.example app"),
            "finding:token-in-url package:\"=com.example app\""
        );
        // Only the flows with that finding show (and the ⚑ mark).
        let shown = v.visible("d");
        assert_eq!(shown.len(), 2, "{shown:?}");
        let texts: Vec<String> = two_passes(&mut v).2.into_iter().map(|t| t.0).collect();
        assert!(texts.iter().any(|t| t == "⚑"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "/x"), "{texts:?}");
    }

    #[test]
    fn findings_follow_the_filter() {
        let f = fixture();
        let mut v = tab(&f);
        let texts: Vec<String> = two_passes(&mut v).2.into_iter().map(|t| t.0).collect();
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("3 findings in 2 flows + 1 info, 2 kinds")),
            "{texts:?}"
        );
        v.set_query("host:a1.test");
        let texts: Vec<String> = two_passes(&mut v).2.into_iter().map(|t| t.0).collect();
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("2 findings in 1 flow, 2 kinds")),
            "{texts:?}"
        );
        assert!(!texts.iter().any(|t| t.starts_with("com.b")), "{texts:?}");
        assert!(texts.iter().any(|t| t == "com.a · 1 flow"), "{texts:?}");
        // A filter on findings themselves.
        v.set_query("finding:secret");
        let texts: Vec<String> = two_passes(&mut v).2.into_iter().map(|t| t.0).collect();
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("2 findings in 1 flow + 1 info, 2 kinds")),
            "{texts:?}"
        );
        // Nothing matches: nothing listed.
        v.set_query("host:nothing.test");
        let texts: Vec<String> = two_passes(&mut v).2.into_iter().map(|t| t.0).collect();
        assert!(texts.iter().any(|t| t == EMPTY_LINE), "{texts:?}");
    }

    #[test]
    fn save_report_opens_a_picker() {
        let f = fixture();
        let mut v = tab(&f);
        let (out, pick) = click(&mut v, SAVE_REPORT);
        assert!(out.is_empty(), "{out:?}");
        let pick = pick.expect("a picker");
        assert_eq!(
            pick,
            Pick::SaveFindings {
                epoch: 1,
                device: Some("d".into()),
                filter: None
            }
        );
        assert!(pick.is_traffic());
        let cmds = crate::pickers::commands_for("d", &pick, vec!["/tmp/f.md".into()]);
        assert!(
            matches!(
                cmds.as_slice(),
                [Command::Proxy(ProxyCommand::ExportFindings { epoch: 1, device: Some(d), filter: None, dest })]
                    if d == "d" && dest == &std::path::PathBuf::from("/tmp/f.md")
            ),
            "{cmds:?}"
        );
        // Its answer is said by the view.
        v.after_pick(&pick, true, None);
        v.on_event(
            "d",
            &aemu_core::Event::Saved {
                what: aemu_core::SAVED_FINDINGS.into(),
                path: "/tmp/f.md".into(),
            },
        );
        let (ok, line) = v.action_line().expect("said");
        assert!(ok && line.contains("Findings report"), "{line}");
        assert!(!line.contains("filtered"), "{line}");
        // A snapshot of another store is not used.
        let mut other = f.snap.clone();
        other.epoch = 9;
        v.set_findings(Arc::new(other));
        let texts: Vec<String> = two_passes(&mut v).2.into_iter().map(|t| t.0).collect();
        assert!(texts.iter().any(|t| t == EMPTY_LINE), "{texts:?}");
    }

    fn tech(name: &'static str, category: TechCategory, version: Option<&str>) -> Finding {
        Finding {
            kind: FindingKind::Technology,
            side: Side::Response,
            at: Where::Tech {
                category,
                version: version.map(Into::into),
                evidence: "Server header",
            },
            rule: name,
        }
    }

    #[test]
    fn technologies_section_rows_filter_flows() {
        let mut f = fixture();
        let id_of = |host: &str| f.rows.iter().find(|r| r.host == host).expect("row").id;
        let (a1, b1) = (id_of("a1.test"), id_of("b1.test"));
        let before = group(&f.snap, &f.rows, None);
        f.snap.tech.insert(
            a1,
            vec![
                tech("nginx", TechCategory::WebServer, Some("1.25.3")),
                tech("Cloudflare", TechCategory::Edge, None),
            ],
        );
        f.snap
            .tech
            .insert(b1, vec![tech("Express", TechCategory::Framework, None)]);
        // No kind group for them, and the counts don't change.
        assert_eq!(group(&f.snap, &f.rows, None), before);
        // Even when a list carries one, it has no group.
        let mut odd = f.snap.clone();
        odd.by_flow
            .entry(a1)
            .or_default()
            .push(tech("nginx", TechCategory::WebServer, None));
        assert_eq!(group(&odd, &f.rows, None), before);
        let mut v = tab(&f);
        let texts: Vec<String> = two_passes(&mut v).2.into_iter().map(|t| t.0).collect();
        let at = |t: &str| {
            texts
                .iter()
                .position(|x| x == t)
                .unwrap_or_else(|| panic!("{t} in {texts:?}"))
        };
        assert!(
            texts.iter().any(|t| t == "Technologies · 2 hosts"),
            "{texts:?}"
        );
        // Grouped by app; by host, the web server before the edge.
        assert!(at("com.a") < at("nginx 1.25.3"));
        assert!(at("nginx 1.25.3") < at("Cloudflare"));
        assert!(at("Cloudflare") < at("com.b"));
        assert!(at("com.b") < at("Express"));
        for t in [
            "Web server",
            "CDN, WAF or edge",
            "Language or framework",
            TECH_HINT,
        ] {
            at(t);
        }
        // A host row filters the Flows view to that host and app.
        let (out, pick) = click(&mut v, "a1.test");
        assert!(out.is_empty() && pick.is_none(), "{out:?}");
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert_eq!(v.query_text(), "host:a1.test package:=com.a");
        assert_eq!(v.visible("d").len(), 1);
        assert_eq!(
            tech_filter_query("a b.test", "com.example app"),
            "host:\"a b.test\" package:\"=com.example app\""
        );
        // The table follows the Flows filter.
        let mut v = tab(&f);
        v.set_query("host:b1.test");
        let texts: Vec<String> = two_passes(&mut v).2.into_iter().map(|t| t.0).collect();
        assert!(texts.iter().any(|t| t == "Express"), "{texts:?}");
        assert!(!texts.iter().any(|t| t == "nginx 1.25.3"), "{texts:?}");
    }

    #[test]
    fn technologies_sort_by_host_or_category() {
        let row = |host: &str, name: &'static str, category| TechRow {
            package: "com.a".into(),
            host: host.into(),
            name,
            category,
            version: None,
            evidence: "Server header",
        };
        let rows = [
            row("a.test", "Cloudflare", TechCategory::Edge),
            row("b.test", "nginx", TechCategory::WebServer),
        ];
        let names = |by_category| -> Vec<&str> {
            tech_by_app(&rows, by_category)[0]
                .rows
                .iter()
                .map(|r| r.name)
                .collect()
        };
        assert_eq!(names(false), ["Cloudflare", "nginx"]);
        assert_eq!(names(true), ["nginx", "Cloudflare"]);
        // Versions and names are drawn plain.
        let mut r = row("a.test", "nginx", TechCategory::WebServer);
        r.version = Some("1.2\u{202e}".into());
        assert!(!tech_label(&r).contains('\u{202e}'));
    }

    /// The texts the view draws (after a first pass that lays it out).
    fn draw(
        v: &mut FindingsView,
        groups: &[KindCount],
        with: FindingsCount,
        pending: usize,
    ) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut texts = vec![];
        for _ in 0..2 {
            let input = table::testing::input((1000.0, 900.0), vec![]);
            let mut every = false;
            let mut output = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", groups, with, pending, &mut every);
            });
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect();
        }
        texts
    }

    #[test]
    fn filtered_report_names_the_filter_and_says_n_of_m() {
        let f = fixture();
        let mut v = tab(&f);
        v.set_query("host:a1.test");
        let (_, pick) = click(&mut v, SAVE_REPORT);
        let pick = pick.expect("a picker");
        let a1 = v
            .rows()
            .iter()
            .find(|r| r.host == "a1.test")
            .expect("a1")
            .id;
        assert_eq!(
            pick,
            Pick::SaveFindings {
                epoch: 1,
                device: Some("d".into()),
                filter: Some(("host:a1.test".into(), vec![a1]))
            }
        );
        let cmds = crate::pickers::commands_for("d", &pick, vec!["/tmp/f.md".into()]);
        assert!(
            matches!(
                cmds.as_slice(),
                [Command::Proxy(ProxyCommand::ExportFindings { filter: Some((q, ids)), .. })]
                    if q == "host:a1.test" && ids == &[a1]
            ),
            "{cmds:?}"
        );
        v.after_pick(&pick, true, None);
        v.on_event(
            "d",
            &aemu_core::Event::Saved {
                what: aemu_core::SAVED_FINDINGS.into(),
                path: "/tmp/f.md".into(),
            },
        );
        let (ok, line) = v.action_line().expect("said");
        assert!(
            ok && line.ends_with("Saved 1 of 3 flows (filtered)"),
            "{line}"
        );
    }

    // ---- Highlights: only text from the phone or its traffic ------------

    use crate::panels::app_report::tests::{highlighter, marked_in};
    use crate::panels::finding_explain::{FindingsMatcher, explain, show_explained};

    /// Each piece drawn on a highlight background, with the whole text it
    /// is part of.
    fn marked_with_text(shapes: &[egui::epaint::ClippedShape]) -> Vec<(String, String)> {
        fn walk(shape: &egui::Shape, out: &mut Vec<(String, String)>) {
            match shape {
                egui::Shape::Text(t) => {
                    let job = &t.galley.job;
                    for sec in &job.sections {
                        if sec.format.background != egui::Color32::TRANSPARENT {
                            let piece = job
                                .text
                                .get(sec.byte_range.start.0..sec.byte_range.end.0)
                                .unwrap_or("");
                            out.push((job.text.clone(), piece.to_owned()));
                        }
                    }
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        let mut out = vec![];
        for s in shapes {
            walk(&s.shape, &mut out);
        }
        out
    }

    /// The Findings view of device `d` drawn with `hl`: the texts drawn and
    /// the pieces marked.
    fn draw_view(
        snap: &FindingsSnapshot,
        rows: &[FlowSummary],
        hl: &Arc<Highlighter>,
    ) -> (Vec<String>, Vec<String>) {
        let mut v = FindingsView {
            highlighter: Arc::clone(hl),
            ..FindingsView::default()
        };
        let (groups, with) = v.groups(snap, rows, 1, Some("d"), (0, &|_| true));
        let ctx = egui::Context::default();
        let (mut texts, mut marked) = (vec![], vec![]);
        for _ in 0..2 {
            let input = table::testing::input((1000.0, 1400.0), vec![]);
            let mut every = false;
            let mut o = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", &groups, with, 0, &mut every);
            });
            o.textures_delta.clear();
            texts = o
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                    _ => None,
                })
                .collect();
            marked = marked_in(&o.shapes);
        }
        (texts, marked)
    }

    /// What the Findings of device `d` list for `hl`'s first word.
    fn listed(
        snap: &FindingsSnapshot,
        store: &FlowStore,
        hl: &Highlighter,
    ) -> Vec<aemu_core::MatchEntry> {
        let mut m = FindingsMatcher::default();
        let snap = Arc::new(snap.clone());
        let mut list = None;
        for _ in 0..100 {
            list = m.step(Some(Arc::clone(&snap)), Some((store, snap.epoch)), "d", hl);
            if list.is_some() {
                break;
            }
        }
        let list = list.expect("the pass ends");
        let key = *hl.keys().first().expect("a word");
        list.bucket(key, aemu_core::HighlightSource::Findings)
            .map(|b| b.entries.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// The explanations of `findings` drawn as the Overview draws them.
    fn draw_explained(findings: &[Finding], hl: &Highlighter) -> Vec<(String, String)> {
        let (shown, more) = explain(findings);
        let mut marks = crate::panels::marks::TextMarks::default();
        let ctx = egui::Context::default();
        let mut o = ctx.run_ui(egui::RawInput::default(), |ui| {
            show_explained(ui, &shown, more, (hl, &mut marks));
        });
        o.textures_delta.clear();
        marked_with_text(&o.shapes)
    }

    #[test]
    fn findings_heading_is_never_highlighted() {
        let f = fixture();
        let hl = highlighter(&["secret"]);
        let (texts, marked) = draw_view(&f.snap, &f.rows, &hl);
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("Secret or personal data")),
            "{texts:?}"
        );
        assert!(marked.is_empty(), "{marked:?}");
        // The secret is in a body: nothing from the traffic names the word.
        let entries = listed(&f.snap, &f.store, &hl);
        assert!(entries.is_empty(), "{entries:?}");
    }

    #[test]
    fn findings_marks_only_the_header_name() {
        let mut f = fixture();
        let id = f.rows.iter().find(|r| r.host == "a1.test").expect("a1").id;
        let header = finding(
            FindingKind::Secret,
            "aws-access-key",
            Where::Header("X-Secret-Token".into()),
        );
        f.snap.by_flow = HashMap::from([(id, vec![header.clone()])]);
        let hl = highlighter(&["secret"]);
        // The Findings view names no header: nothing marked there.
        let (_, marked) = draw_view(&f.snap, &f.rows, &hl);
        assert!(marked.is_empty(), "{marked:?}");
        // The explanation marks the name only, never the title.
        let marked = draw_explained(std::slice::from_ref(&header), &hl);
        assert_eq!(
            marked,
            [(
                "Seen in the response header X-Secret-Token (rule aws-access-key)".to_owned(),
                "Secret".to_owned()
            )],
        );
        // Listed once, for the name alone.
        let entries = listed(&f.snap, &f.store, &hl);
        assert_eq!(entries.len(), 1, "{entries:?}");
        let e = entries.first().expect("one");
        assert_eq!(e.hits, 1, "only the name");
        assert_eq!(e.snippet.shown(true).text, "X-Secret-Token");
        assert_eq!(
            e.target,
            aemu_core::JumpTarget::Finding { epoch: 1, flow: id }
        );
    }

    #[test]
    fn explained_title_and_why_are_never_marked() {
        let body = finding(FindingKind::Secret, "aws-access-key", Where::Body);
        let cookie = finding(
            FindingKind::CookieNoSecure,
            "cookie-no-secure",
            Where::Cookie("sid".into()),
        );
        // Words from the titles, the severities, the why, the fixed wording
        // and the rule ids: none of them is the phone's.
        let hl = highlighter(&[
            "secret",
            "personal",
            "high",
            "credential",
            "seen",
            "aws",
            "cookie",
            "low",
            "response",
            "rule",
        ]);
        let marked = draw_explained(&[body, cookie], &hl);
        assert!(marked.is_empty(), "{marked:?}");
        // The cookie's own name still is, and only it.
        let named = finding(
            FindingKind::CookieNoSecure,
            "cookie-no-secure",
            Where::Cookie("secret_cookie".into()),
        );
        let marked = draw_explained(&[named], &hl);
        let pieces: Vec<&str> = marked.iter().map(|(_, p)| p.as_str()).collect();
        assert_eq!(pieces, ["secret", "cookie"], "{marked:?}");
    }

    #[test]
    fn missing_header_name_is_never_highlighted() {
        // A missing header's name is our own fixed name, never the phone's.
        let mut f = fixture();
        let id = f.rows.iter().find(|r| r.host == "a1.test").expect("a1").id;
        let missing = finding(
            FindingKind::MissingHsts,
            "missing-hsts",
            Where::Missing("Strict-Transport-Security".into()),
        );
        f.snap.by_flow = HashMap::from([(id, vec![missing.clone()])]);
        let hl = highlighter(&["security"]);
        let marked = draw_explained(std::slice::from_ref(&missing), &hl);
        assert!(marked.is_empty(), "{marked:?}");
        let entries = listed(&f.snap, &f.store, &hl);
        assert!(entries.is_empty(), "{entries:?}");
    }

    #[test]
    fn redacted_and_cut_names_mark_only_the_phone_text() {
        // `[redacted]` stands in for a secret-looking name: our word.
        let redacted = finding(
            FindingKind::Secret,
            "aws-access-key",
            Where::Header("[redacted]".into()),
        );
        let hl = highlighter(&["redacted"]);
        assert!(draw_explained(&[redacted], &hl).is_empty());
        // A cut name: the `…` added by the cut is ours.
        let long = format!("{}x", "a".repeat(80));
        let cut = finding(FindingKind::Secret, "aws-access-key", Where::Header(long));
        let hl = highlighter(&["…"]);
        assert!(draw_explained(&[cut], &hl).is_empty());
    }

    #[test]
    fn technology_marks_only_its_version() {
        let mut f = fixture();
        let id = f.rows.iter().find(|r| r.host == "a1.test").expect("a1").id;
        let nginx = tech("nginx", TechCategory::WebServer, Some("1.25.3"));
        // The fixture's other findings (in a body or the URL) keep the view
        // drawn and name no word from the traffic.
        f.snap.tech = HashMap::from([(id, vec![nginx.clone()])]);
        let hl = highlighter(&["nginx", "web", "server", "1.25"]);
        let (texts, marked) = draw_view(&f.snap, &f.rows, &hl);
        assert!(texts.iter().any(|t| t == "nginx 1.25.3"), "{texts:?}");
        assert_eq!(marked, ["1.25"]);
        let marked = draw_explained(std::slice::from_ref(&nginx), &hl);
        let pieces: Vec<&str> = marked.iter().map(|(_, p)| p.as_str()).collect();
        assert_eq!(pieces, ["1.25"], "{marked:?}");
        // Only the version's word is listed.
        for (word, n) in [("nginx", 0), ("server", 0), ("1.25", 1)] {
            let one = highlighter(&[word]);
            assert_eq!(listed(&f.snap, &f.store, &one).len(), n, "{word}");
        }
        // No version: nothing at all.
        f.snap.tech = HashMap::from([(id, vec![tech("nginx", TechCategory::WebServer, None)])]);
        let (_, marked) = draw_view(&f.snap, &f.rows, &hl);
        assert!(marked.is_empty(), "{marked:?}");
        assert!(listed(&f.snap, &f.store, &highlighter(&["nginx"])).is_empty());
    }

    /// Fix round 1: an endpoint marked Not an issue leaves its kind's
    /// counts and endpoint list, the kind goes when every endpoint is
    /// suppressed, and "Show suppressed" brings them back.
    #[test]
    fn suppressed_endpoint_is_hidden_in_findings() {
        use super::super::assessment::SuppressCtx;
        use aemu_core::{SuppressKey, Suppression};
        let f = fixture();
        let sup = |hosts: &[&str]| -> Arc<Vec<Suppression>> {
            Arc::new(
                hosts
                    .iter()
                    .map(|h| Suppression {
                        key: SuppressKey::finding(FindingKind::Cleartext, h, "/x"),
                        reason: "Test server".into(),
                        at: OffsetDateTime::UNIX_EPOCH,
                    })
                    .collect(),
            )
        };
        let cleartext = |v: &mut FindingsView| {
            let (groups, _) = v.groups(&f.snap, &f.rows, 1, Some("d"), (0, &|_| true));
            groups
                .into_iter()
                .find(|g| g.kind == FindingKind::Cleartext)
                .map(|g| (g.flows, g.endpoints.len()))
        };
        let mut v = FindingsView::default();
        assert_eq!(cleartext(&mut v), Some((2, 2)), "a1 and a2");
        // Without a workspace nothing is hidden.
        v.suppress = SuppressCtx {
            workspace: None,
            list: sup(&["a1.test"]),
            show: false,
        };
        assert_eq!(cleartext(&mut v), Some((2, 2)));
        v.suppress.workspace = Some("0123456789abcdef".into());
        assert_eq!(cleartext(&mut v), Some((1, 1)), "a1 hidden");
        v.suppress.show = true;
        assert_eq!(cleartext(&mut v), Some((2, 2)), "shown again");
        v.suppress = SuppressCtx {
            workspace: Some("0123456789abcdef".into()),
            list: sup(&["a1.test", "a2.test"]),
            show: false,
        };
        assert_eq!(cleartext(&mut v), None, "every endpoint hidden: no kind");
    }
}
