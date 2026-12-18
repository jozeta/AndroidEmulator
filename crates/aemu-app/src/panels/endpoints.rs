//! The Traffic tab's Map view: the endpoints the traffic shows, grouped as
//! the "Group by" menu says (`MapGrouping`): App › Site (the first view),
//! Site › App, Site (every app together) or a Flat list. The trees end in
//! one row per path template (`/users/{id}`) and method, drawn as aligned
//! columns: a method tag, the template (its placeholders muted), a count bar
//! scaled to the group's busiest endpoint, status chips ("200 ×118") and
//! errors and findings as words. The Flat list is a table of one row per
//! endpoint whose column titles sort it. A click on a row (or Enter when it
//! has the focus) shows its flows in the Flows view (`package:` `host:`
//! `method:` `path:`; no `package:` where every app is together); "Find a
//! path" narrows the rows by template or host without building the map
//! again. "Copy list" puts the map on the clipboard as plain text and "Save
//! as Markdown…" writes it (`ProxyCommand::ExportEndpoints`), both grouped
//! as shown.
//!
//! The map is built by `aemu_core::build_map_where` and rebuilt at most once
//! a second, never every frame (another grouping, scope or filter at once).
//! Names came from the device and the network: the core made them plain
//! (`sanitize_line`) and cut them; templates are cut again here for drawing,
//! and the typed find text is cut before it is shown.

use super::listnav::ListNav;
use super::table::{self, Col, Spec, mono};
use super::traffic_filters as filt;
use crate::theme::{self, Palette};
use crate::widgets::{muted, truncate};
use aemu_core::{EndpointMap, FlatEndpoint, MapGrouping, MapNode, MethodNode, NodeKind, PathNode};
use egui::collapsing_header::{CollapsingState, paint_default_icon};
use egui::text::{LayoutJob, TextFormat, TextWrapping};
use egui::{
    Align, Button, Color32, ComboBox, FontId, Id, Label, Layout, Rect, RichText, Role, Sense,
    Stroke, TextEdit, TextStyle, Ui, WidgetInfo, pos2, vec2,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Copies the map as a plain list.
pub const COPY_LIST: &str = "Copy list";
/// Saves the map as a Markdown file.
pub const SAVE_MARKDOWN: &str = "Save as Markdown…";
/// The grouping menu's label.
pub const GROUP_BY: &str = "Group by";
/// Under the buttons, after the grouping's own words: what a click does.
const ABOUT_TAIL: &str = "Numbers in a path ({id}) stand for ids; queries are left out. Click a row to see its flows in the Flows view.";
/// Where apps are shown: what "unknown" means.
const UNKNOWN_NOTE: &str = "\"unknown\" holds the flows no app could be proven for.";
/// No flows (in scope).
pub const EMPTY_LINE: &str = "No traffic to map yet.";
/// Why the buttons are off.
pub const NOTHING_TO_EXPORT: &str = "No traffic to export yet";
/// The same reason, written out under the buttons when the map is empty.
pub const EXPORT_OFF_LINE: &str =
    "Copy list and Save as Markdown are off: no traffic to export yet.";
/// The find box's label.
pub const FIND_LABEL: &str = "Find a path";
/// The map is rebuilt at most this often.
pub const REBUILD_EVERY: Duration = Duration::from_secs(1);
/// Path templates drawn per host (the list and the Markdown have them all).
const DRAWN_TEMPLATES: usize = 300;
/// Characters of a template drawn.
const TEMPLATE_SHOWN: usize = 160;
/// Characters of the find text kept and echoed.
const FIND_CHARS: usize = 120;
/// A host is open at first when its app has at most this many hosts.
const OPEN_HOSTS_UP_TO: usize = 8;
/// The count bar: full width, height and the least width drawn.
const BAR_FULL: f32 = 72.0;
const BAR_HEIGHT: f32 = 4.0;
const BAR_MIN: f32 = 2.0;
/// The template column's narrowest and widest width.
const PATH_MIN: f32 = 120.0;
const PATH_MAX: f32 = 520.0;
/// The find field's width, and the width from which the toolbar is one row.
const FIND_WIDTH: f32 = 200.0;
const TOOLBAR_ONE_ROW: f32 = 900.0;
/// Space between columns, and inside a row, tag and chip.
const GAP: f32 = 12.0;
const ROW_PAD: f32 = 6.0;
const TAG_PAD: f32 = 6.0;
const CHIP_PAD: f32 = 6.0;
const CHIP_GAP: f32 = 4.0;
const ROW_GAP: f32 = 2.0;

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
            parts.push(if key == "package" {
                filt::package_token(v)
            } else {
                filt::token(false, key, v)
            });
        }
    }
    if let Some(p) = template.and_then(path_prefix) {
        parts.push(filt::token(false, "path", p));
    }
    parts.join(" ")
}

/// The line under the buttons: how the map is grouped, what the numbers
/// in a path mean, what a click does and, where apps are shown, what
/// "unknown" means.
pub fn about_line(grouping: MapGrouping) -> String {
    let head = match grouping {
        MapGrouping::AppSite => "Endpoints by app, then site.",
        MapGrouping::SiteApp => "Endpoints by site, then the app that connected.",
        MapGrouping::Site => "Endpoints by site, every app together.",
        MapGrouping::Flat => {
            "One row per endpoint (site, path and method); click a column title to sort."
        }
    };
    if grouping == MapGrouping::Site {
        format!("{head} {ABOUT_TAIL}")
    } else {
        format!("{head} {ABOUT_TAIL} {UNKNOWN_NOTE}")
    }
}

/// The Flows filter of a group's "Show flows": the `outer` group alone, or
/// its `inner` group in it (App › Site: an app, then a site; Site › App: a
/// site, then an app; Site has no inner group).
pub fn group_query(grouping: MapGrouping, outer: &str, inner: Option<&str>) -> String {
    match (grouping, inner) {
        (MapGrouping::AppSite, host) => filter_query(outer, host, None, None),
        (MapGrouping::SiteApp, Some(app)) => filter_query(app, Some(outer), None, None),
        _ => filter_query("", Some(outer), None, None),
    }
}

/// The id of a group's open or closed state: one per grouping, so each
/// grouping keeps its own.
fn node_id(id: &str, grouping: MapGrouping, parent: &str, name: &str) -> Id {
    Id::unique(("map-node", id, grouping.name(), parent, name))
}

/// The id of a flat row's focusable cell (by its index in the map).
fn flat_row_id(id: &str, index: usize) -> Id {
    Id::unique(("map-flat-row", id, index))
}

/// The Flat list's columns, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlatSort {
    Site,
    Path,
    Method,
    Requests,
    Statuses,
    Errors,
    Findings,
    Apps,
}

impl FlatSort {
    const ALL: [FlatSort; 8] = [
        FlatSort::Site,
        FlatSort::Path,
        FlatSort::Method,
        FlatSort::Requests,
        FlatSort::Statuses,
        FlatSort::Errors,
        FlatSort::Findings,
        FlatSort::Apps,
    ];

    /// Numbers sort from the biggest at first; names from A.
    fn starts_descending(self) -> bool {
        matches!(
            self,
            FlatSort::Requests | FlatSort::Statuses | FlatSort::Errors | FlatSort::Findings
        )
    }
}

/// The Flat list's columns (the names and numbers are plain text).
const FLAT_COLUMNS: [Col<'static>; 8] = [
    Col::new("Site", 180.0),
    Col::fill("Path"),
    Col::new("Method", 72.0),
    Col::new("Requests", 76.0).numeric(),
    Col::new("Statuses", 150.0).priority(3),
    Col::new("Errors", 60.0).numeric().priority(2),
    Col::new("Findings", 68.0).numeric().priority(2),
    Col::new("Apps", 170.0).priority(4),
];

#[cfg(test)]
thread_local! {
    /// Sort keys made (the tests check they are made once per row).
    static WORST_CLASS_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// An endpoint's worst status class (5xx, then 4xx, then 1xx, 3xx and
/// other, then 2xx) as a rank, with that class's count: the Statuses sort.
fn worst_class(statuses: &BTreeMap<u16, u32>) -> (u8, u32) {
    #[cfg(test)]
    WORST_CLASS_CALLS.with(|n| n.set(n.get() + 1));
    let rank = |c: u16| match c {
        5 => 4,
        4 => 3,
        2 => 1,
        _ => 2,
    };
    let mut classes: BTreeMap<u16, u32> = BTreeMap::new();
    for (status, n) in statuses {
        let total = classes.entry(class_of(*status)).or_insert(0);
        *total = total.saturating_add(*n);
    }
    classes
        .into_iter()
        .map(|(c, n)| (rank(c), n))
        .max()
        .unwrap_or((0, 0))
}

/// A flat endpoint's apps in words: "com.a, unknown" (and "and 3 more").
fn apps_text(e: &FlatEndpoint) -> String {
    let mut out = e.apps.join(", ");
    if e.more_apps > 0 {
        out.push_str(&format!(" and {} more", e.more_apps));
    }
    out
}

/// `rows` (indices into `flat`) sorted by `key`, on the keys each row
/// made once; equal rows keep their order (the map's: busiest first).
fn flat_order(flat: &[FlatRow], rows: &[usize], key: FlatSort, descending: bool) -> Vec<usize> {
    let mut out = rows.to_vec();
    let get = |i: usize| flat.get(i);
    out.sort_by(|&a, &b| {
        let (Some(a), Some(b)) = (get(a), get(b)) else {
            return std::cmp::Ordering::Equal;
        };
        // The texts: 0 the site, 2 the method, 7 the apps.
        let ord = match key {
            FlatSort::Site => a.text[0].cmp(&b.text[0]),
            FlatSort::Path => a.template.cmp(&b.template),
            FlatSort::Method => a.text[2].cmp(&b.text[2]),
            FlatSort::Requests => a.count.cmp(&b.count),
            FlatSort::Statuses => a.worst.cmp(&b.worst),
            FlatSort::Errors => a.errors.cmp(&b.errors),
            FlatSort::Findings => a.findings.cmp(&b.findings),
            FlatSort::Apps => a.text[7].cmp(&b.text[7]),
        };
        if descending { ord.reverse() } else { ord }
    });
    out
}

/// How a chip or a note is coloured. The words always carry the meaning;
/// the colour only repeats it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tone {
    /// 2xx.
    Ok,
    /// 1xx, 3xx and anything else.
    Neutral,
    /// 4xx; findings.
    Warn,
    /// 5xx; errors.
    Bad,
}

impl Tone {
    fn of_class(class: u16) -> Self {
        match class {
            2 => Self::Ok,
            4 => Self::Warn,
            5 => Self::Bad,
            _ => Self::Neutral,
        }
    }

    /// The fill and the text colour.
    fn colors(self, p: &Palette) -> (Color32, Color32) {
        let (base, text) = match self {
            Self::Ok => (p.ok, p.ok_text),
            Self::Neutral => (p.muted, p.muted),
            Self::Warn => (p.warn, p.warn_text),
            Self::Bad => (p.bad, p.bad_text),
        };
        (base.gamma_multiply(0.16), text)
    }
}

/// A status's class (`2` for 2xx), or `0` outside 100..600.
fn class_of(status: u16) -> u16 {
    if (100..600).contains(&status) {
        status / 100
    } else {
        0
    }
}

/// The status chips of an endpoint: one per status when there are three
/// or fewer ("200 ×118"), otherwise one per class ("2xx ×120"), "other"
/// last.
fn status_chips(statuses: &BTreeMap<u16, u32>) -> Vec<(String, Tone)> {
    if statuses.len() <= 3 {
        return statuses
            .iter()
            .map(|(s, n)| (format!("{s} ×{n}"), Tone::of_class(class_of(*s))))
            .collect();
    }
    let mut classes: BTreeMap<u16, u32> = BTreeMap::new();
    for (status, n) in statuses {
        let total = classes.entry(class_of(*status)).or_insert(0);
        *total = total.saturating_add(*n);
    }
    let mut chips: Vec<(String, Tone)> = classes
        .iter()
        .filter(|(c, _)| **c != 0)
        .map(|(c, n)| (format!("{c}xx ×{n}"), Tone::of_class(*c)))
        .collect();
    if let Some(n) = classes.get(&0) {
        chips.push((format!("other ×{n}"), Tone::Neutral));
    }
    chips
}

/// One chip for an endpoint when there's no room for all: the worst class
/// (5xx, then 4xx, then 1xx, 3xx and other, then 2xx) with its count.
fn summary_chip(statuses: &BTreeMap<u16, u32>) -> Option<(String, Tone)> {
    let rank = |c: u16| match c {
        5 => 4,
        4 => 3,
        2 => 1,
        _ => 2,
    };
    let mut classes: BTreeMap<u16, u32> = BTreeMap::new();
    for (status, n) in statuses {
        let total = classes.entry(class_of(*status)).or_insert(0);
        *total = total.saturating_add(*n);
    }
    let (class, n) = classes.into_iter().max_by_key(|(c, _)| rank(*c))?;
    let label = if class == 0 {
        format!("other ×{n}")
    } else {
        format!("{class}xx ×{n}")
    };
    Some((label, Tone::of_class(class)))
}

/// Errors and findings, as words.
fn notes(m: &MethodNode) -> Vec<(String, Tone)> {
    let mut out = Vec::new();
    if m.errors > 0 {
        out.push((plural(m.errors as usize, "error"), Tone::Bad));
    }
    if m.findings > 0 {
        out.push((plural(m.findings as usize, "finding"), Tone::Warn));
    }
    out
}

/// The count bar's width for `count` flows when the busiest endpoint has
/// `busiest`: in proportion, never under `BAR_MIN` nor over `full`.
fn bar_width(count: u32, busiest: u32, full: f32) -> f32 {
    if busiest == 0 {
        return BAR_MIN;
    }
    let share = (f64::from(count) / f64::from(busiest)).min(1.0) as f32;
    (full * share).clamp(BAR_MIN, full)
}

/// A template as text, its placeholders (`{id}`, `{uuid}`, `{redacted}`, any
/// closed `{…}`) in `quiet` and the literal parts in `text`.
fn template_job(template: &str, font: FontId, text: Color32, quiet: Color32) -> LayoutJob {
    let mut job = LayoutJob::default();
    let mut add = |part: &str, color: Color32| {
        if !part.is_empty() {
            job.append(part, 0.0, TextFormat::simple(font.clone(), color));
        }
    };
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let Some(len) = rest[open..].find('}') else {
            break;
        };
        add(&rest[..open], text);
        add(&rest[open..=open + len], quiet);
        rest = &rest[open + len + 1..];
    }
    add(rest, text);
    job
}

/// The id of an endpoint row (for the keyboard focus).
fn row_id(id: &str, package: &str, host: &str, template: &str, method: &str) -> Id {
    Id::unique(("map-row", id, package, host, template, method))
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

/// The scope a map was made for: the device, whether every device, and the
/// Flows filter's generation (a new filter is shown at once).
pub type Scope = (String, bool, u64);

#[derive(Debug)]
struct Cached {
    scope: Scope,
    grouping: MapGrouping,
    data: u64,
    built: Instant,
    map: Arc<EndpointMap>,
}

/// The map as last built, the find text, the grouping and the Flat list's
/// sort and keyboard state.
#[derive(Debug)]
pub struct EndpointsView {
    cache: Option<Cached>,
    /// "Find a path": narrows the rows drawn, never the map.
    find: String,
    /// The rows of the map shown, prepared once per map.
    rows: Option<Prepared>,
    /// "Group by" (kept per device window).
    grouping: MapGrouping,
    /// The Flat list's sort column, and whether from the biggest.
    sort: (FlatSort, bool),
    /// The Flat list's keyboard and selection.
    nav: ListNav,
}

impl Default for EndpointsView {
    fn default() -> Self {
        EndpointsView {
            cache: None,
            find: String::new(),
            rows: None,
            grouping: MapGrouping::default(),
            sort: (FlatSort::Requests, true),
            nav: ListNav::default(),
        }
    }
}

impl EndpointsView {
    /// The "Find a path" text (kept per device).
    pub fn find_text(&self) -> &str {
        &self.find
    }

    pub fn set_find_text(&mut self, text: &str) {
        self.find = text.to_owned();
    }

    /// The "Group by" choice (kept per device).
    pub fn grouping(&self) -> MapGrouping {
        self.grouping
    }

    /// Another grouping: the map is built again at once.
    pub fn set_grouping(&mut self, grouping: MapGrouping) {
        if grouping != self.grouping {
            self.grouping = grouping;
            self.nav = ListNav::default();
        }
    }

    /// The map for `scope` and `data` (a number that changes whenever the
    /// rows or the findings do), grouped as chosen. Built again only when
    /// `data` changed and a second has passed since the last build, or at
    /// once when the scope or the grouping changed. The flag says the map
    /// shown is older than the data: draw again once the second is up.
    pub fn map(
        &mut self,
        now: Instant,
        scope: Scope,
        data: u64,
        build: impl FnOnce(MapGrouping) -> EndpointMap,
    ) -> (Arc<EndpointMap>, bool) {
        if let Some(c) = &self.cache
            && c.scope == scope
            && c.grouping == self.grouping
        {
            if c.data == data {
                return (Arc::clone(&c.map), false);
            }
            if now.saturating_duration_since(c.built) < REBUILD_EVERY {
                return (Arc::clone(&c.map), true);
            }
        }
        let map = Arc::new(build(self.grouping));
        self.cache = Some(Cached {
            scope,
            grouping: self.grouping,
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
        map: &Arc<EndpointMap>,
        every_device: &mut bool,
    ) -> Option<EndpointsAction> {
        let mut action = None;
        let p = theme::palette_of(ui);
        self.toolbar(ui, id, map, every_device, &mut action);
        ui.add(Label::new(RichText::new(about_line(map.grouping)).color(p.muted)).wrap());
        if map.is_empty() {
            muted(ui, EXPORT_OFF_LINE);
            ui.add_space(8.0);
            ui.label(EMPTY_LINE);
            return action;
        }
        if self.find.chars().count() > FIND_CHARS {
            self.find = self.find.chars().take(FIND_CHARS).collect();
        }
        let find = self.find.trim().to_lowercase();
        let shown = sanitize(self.find.trim());
        self.prepare(map, &find);
        let Some(prep) = self.rows.as_ref() else {
            return action;
        };
        ui.add_space(4.0);
        if map.grouping == MapGrouping::Flat {
            let flat = FlatCtx {
                id,
                map,
                prep,
                finding: !find.is_empty(),
                shown: &shown,
            };
            flat_ui(ui, &flat, &mut self.nav, &mut self.sort, &mut action);
            return action;
        }
        let ctx = TreeCtx {
            id,
            grouping: map.grouping,
            finding: !find.is_empty(),
            p: &p,
        };
        egui::ScrollArea::vertical()
            .id_salt(("endpoint-map", id))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut any = false;
                let siblings = map.nodes.len();
                for (node, np) in map.nodes.iter().zip(&prep.nodes) {
                    any |= outer_ui(ui, &ctx, node, np, siblings, &mut action);
                }
                if map.more_nodes > 0 && find.is_empty() {
                    muted(
                        ui,
                        format!(
                            "{} more {} not shown",
                            map.more_nodes,
                            aemu_core::top_word(map.grouping)
                        ),
                    );
                    any = true;
                }
                if !any {
                    ui.add_space(8.0);
                    muted(ui, format!("No paths match \"{shown}\""));
                }
            });
        action
    }

    /// Prepares the rows of `map`, made again only for another map, and
    /// filtered (and the Flat list sorted) again only for another find text
    /// or sort.
    fn prepare(&mut self, map: &Arc<EndpointMap>, find: &str) {
        let fresh = self.rows.as_ref().is_some_and(|r| Arc::ptr_eq(&r.map, map));
        if !fresh {
            self.rows = None;
        }
        let sort = self.sort;
        let rows = self
            .rows
            .get_or_insert_with(|| Prepared::new(map, find, sort));
        if rows.find != find || rows.sort != sort {
            rows.refilter(find, sort);
        }
    }

    /// Copy list, Save as Markdown, All devices, Group by, and the find box
    /// on the right (it wraps under them when narrow).
    fn toolbar(
        &mut self,
        ui: &mut Ui,
        id: &str,
        map: &EndpointMap,
        every_device: &mut bool,
        action: &mut Option<EndpointsAction>,
    ) {
        let mut grouping = self.grouping;
        let mut buttons = |ui: &mut Ui, action: &mut Option<EndpointsAction>| {
            let copy = ui.add_enabled(!map.is_empty(), Button::new(COPY_LIST));
            let save = ui.add_enabled(!map.is_empty(), Button::new(SAVE_MARKDOWN));
            if map.is_empty() {
                copy.on_disabled_hover_text(NOTHING_TO_EXPORT);
                save.on_disabled_hover_text(NOTHING_TO_EXPORT);
            } else {
                if copy.on_hover_text("Copy the map as plain text").clicked() {
                    *action = Some(EndpointsAction::Copy(aemu_core::map_list(map)));
                }
                if save
                    .on_hover_text("Save the map as a Markdown file")
                    .clicked()
                {
                    *action = Some(EndpointsAction::SaveMarkdown);
                }
            }
            ui.checkbox(every_device, "All devices")
                .on_hover_text("Endpoints of every device's flows, not only this device's");
            let label = ui.label(GROUP_BY);
            ComboBox::from_id_salt(("map-group", id))
                .selected_text(grouping.label())
                .show_ui(ui, |ui| {
                    for g in MapGrouping::ALL {
                        ui.selectable_value(&mut grouping, g, g.label());
                    }
                })
                .response
                .labelled_by(label.id);
        };
        if map.is_empty() {
            ui.horizontal_wrapped(|ui| buttons(ui, action));
        } else if ui.available_width() >= TOOLBAR_ONE_ROW {
            // One row with the find box on the right when there's room,
            // else the find box on a row of its own.
            ui.horizontal(|ui| {
                buttons(ui, action);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    self.find_box(ui, id);
                });
            });
        } else {
            ui.horizontal_wrapped(|ui| buttons(ui, action));
            ui.horizontal(|ui| self.find_box(ui, id));
        }
        self.set_grouping(grouping);
    }
    /// "Find a path" and its field (in a right-to-left row, the field comes
    /// first so it sits at the right edge).
    fn find_box(&mut self, ui: &mut Ui, id: &str) {
        let rtl = ui.layout().prefer_right_to_left();
        let field = |ui: &mut Ui, find: &mut String| {
            ui.add(
                TextEdit::singleline(find)
                    .id_salt(("map-find", id))
                    .hint_text("Path or host")
                    .char_limit(FIND_CHARS)
                    .desired_width(FIND_WIDTH),
            )
            .on_hover_text("Show only the paths whose template or host contains this text")
        };
        let edit = if rtl {
            let edit = field(ui, &mut self.find);
            let label = ui.label(FIND_LABEL);
            edit.labelled_by(label.id)
        } else {
            let label = ui.label(FIND_LABEL);
            field(ui, &mut self.find).labelled_by(label.id)
        };
        // Typing here: the Flat list gives the keyboard back.
        if edit.has_focus() {
            self.nav.release();
        }
    }
}

/// Device and network text made plain once more, for text that didn't go
/// through the core (the typed find text).
fn sanitize(text: &str) -> String {
    aemu_core::sanitize_line(&truncate(text, FIND_CHARS), false)
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

/// A header's text: `name` in the text colour, then the muted parts, wide
/// apart.
fn header_job(ui: &Ui, name: &str, rest: &[String], p: &Palette) -> LayoutJob {
    let font = TextStyle::Body.resolve(ui.style());
    let mut job = LayoutJob::default();
    job.append(name, 0.0, TextFormat::simple(font.clone(), p.text));
    for part in rest.iter().filter(|r| !r.is_empty()) {
        job.append(
            &format!("   {part}"),
            0.0,
            TextFormat::simple(font.clone(), p.muted),
        );
    }
    job
}

/// A collapsible header: the toggle, the text (a click on it toggles too),
/// and a small "Show flows" button on the right. True when that button was
/// clicked.
fn header(
    ui: &mut Ui,
    state: &mut CollapsingState,
    job: LayoutJob,
    show_hint: &str,
) -> (egui::Response, bool) {
    let mut show = false;
    let row = ui.horizontal(|ui| {
        state.show_toggle_button(ui, paint_default_icon);
        // Not focusable: the toggle before it already takes the keyboard.
        let text = ui.add(
            Label::new(job)
                .sense(Sense::CLICK)
                .selectable(false)
                .truncate(),
        );
        if text.clicked() {
            state.toggle(ui);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            show = ui
                .add(Button::new(RichText::new("Show flows").small()))
                .on_hover_text(show_hint)
                .clicked();
        });
    });
    (row.response, show)
}

/// One endpoint row, prepared once per map: its texts, its search key and
/// the sizes its cells need.
struct Row {
    /// Indices of its template and method in the host.
    path: usize,
    method: usize,
    /// The method's name.
    name: String,
    /// The template cut to `TEMPLATE_SHOWN` characters, and whether it was.
    template: String,
    cut: bool,
    /// The whole template, lowercase, for "Find a path".
    key: String,
    count: String,
    chips: Vec<(String, Tone)>,
    /// One chip for narrow widths: the worst class.
    summary: Option<(String, Tone)>,
    notes: Vec<(String, Tone)>,
}

/// One host, prepared once per map: its rows, its busiest endpoint (the
/// bars' scale, whatever is found) and its widest cells, in characters
/// (the tag, template, count and chips are monospace).
struct HostPrep {
    key: String,
    rows: Vec<Row>,
    busiest: u32,
    method_chars: usize,
    template_chars: usize,
    count_chars: usize,
    chip_chars: usize,
    chip_count: usize,
    summary_chars: usize,
    /// The row whose notes are the longest.
    notes_row: Option<usize>,
}

impl HostPrep {
    /// The rows of `paths`, whose site is `host` (what "Find a path"
    /// matches besides the template).
    fn new(paths: &[PathNode], host: &str) -> Self {
        let mut rows = Vec::new();
        for (pi, path) in paths.iter().enumerate() {
            let template = truncate(&path.template, TEMPLATE_SHOWN);
            let cut = template != path.template;
            let key = path.template.to_lowercase();
            for (mi, m) in path.methods.iter().enumerate() {
                let chips = status_chips(&m.statuses);
                // One status is its own summary ("500 ×1").
                let summary = match chips.as_slice() {
                    [one] => Some(one.clone()),
                    _ => summary_chip(&m.statuses),
                };
                rows.push(Row {
                    path: pi,
                    method: mi,
                    name: m.method.clone(),
                    template: template.clone(),
                    cut,
                    key: key.clone(),
                    count: m.count.to_string(),
                    chips,
                    summary,
                    notes: notes(m),
                });
            }
        }
        let chars = |s: &str| s.chars().count();
        let most = |f: &dyn Fn(&Row) -> usize| rows.iter().map(f).max().unwrap_or(0);
        let notes_len = |r: &Row| r.notes.iter().map(|(t, _)| chars(t)).sum::<usize>();
        Self {
            key: host.to_lowercase(),
            busiest: paths
                .iter()
                .flat_map(|p| p.methods.iter().map(|m| m.count))
                .max()
                .unwrap_or(0),
            method_chars: most(&|r| chars(&r.name)),
            template_chars: most(&|r| chars(&r.template)),
            count_chars: most(&|r| chars(&r.count)),
            chip_chars: most(&|r| r.chips.iter().map(|(t, _)| chars(t)).sum()),
            chip_count: most(&|r| r.chips.len()),
            summary_chars: most(&|r| r.summary.as_ref().map_or(0, |(t, _)| chars(t))),
            notes_row: rows
                .iter()
                .enumerate()
                .filter(|(_, r)| !r.notes.is_empty())
                .max_by_key(|(_, r)| notes_len(r))
                .map(|(i, _)| i),
            rows,
        }
    }

    /// The rows that match `find` (lowercase; empty matches all), capped
    /// at `DRAWN_TEMPLATES` templates.
    fn view(&self, more_paths: usize, find: &str) -> HostView {
        let mut out = HostView::default();
        let host_matches = find.is_empty() || self.key.contains(find);
        let mut last = None;
        let mut beyond = 0usize;
        for (i, r) in self.rows.iter().enumerate() {
            if !(host_matches || r.key.contains(find)) {
                continue;
            }
            if last != Some(r.path) {
                last = Some(r.path);
                out.paths += 1;
                if out.paths > DRAWN_TEMPLATES {
                    beyond += 1;
                }
            }
            out.endpoints += 1;
            if out.paths <= DRAWN_TEMPLATES {
                out.rows.push(i);
            }
        }
        // Templates the core dropped can't be matched: counted only when
        // not finding.
        let dropped = if find.is_empty() { more_paths } else { 0 };
        out.paths += dropped;
        out.more = beyond + dropped;
        out
    }
}

/// What of one host is shown for the find text.
#[derive(Default)]
struct HostView {
    /// Indices into `HostPrep::rows`.
    rows: Vec<usize>,
    /// Matching templates and endpoints in all, and templates not drawn.
    paths: usize,
    endpoints: usize,
    more: usize,
}

/// Whether a node at `depth` holds paths: every node of Site, the inner
/// level of the two-level trees.
fn is_leaf(grouping: MapGrouping, depth: usize) -> bool {
    grouping == MapGrouping::Site || depth > 0
}

/// One node of the tree, prepared once per map: its children's, or (a
/// node holding paths) its rows and what the find text shows of them.
struct NodePrep {
    children: Vec<NodePrep>,
    leaf: Option<(HostPrep, HostView)>,
}

impl NodePrep {
    /// `parent` is the outer node's name for an inner node.
    fn new(node: &MapNode, grouping: MapGrouping, parent: Option<&str>) -> Self {
        if is_leaf(grouping, usize::from(parent.is_some())) {
            // The site "Find a path" matches: the node itself, or (Site ›
            // App) the site it is in.
            let host = match (grouping, parent) {
                (MapGrouping::SiteApp, Some(site)) => site,
                _ => node.name.as_str(),
            };
            return NodePrep {
                children: Vec::new(),
                leaf: Some((HostPrep::new(&node.paths, host), HostView::default())),
            };
        }
        NodePrep {
            children: node
                .children
                .iter()
                .map(|c| NodePrep::new(c, grouping, Some(&node.name)))
                .collect(),
            leaf: None,
        }
    }

    fn refilter(&mut self, node: &MapNode, find: &str) {
        if let Some((prep, view)) = &mut self.leaf {
            *view = prep.view(node.more_paths, find);
        }
        for (child, n) in self.children.iter_mut().zip(&node.children) {
            child.refilter(n, find);
        }
    }

    /// Paths shown for the find text (a node holding paths).
    fn paths_shown(&self) -> usize {
        self.leaf.as_ref().map_or(0, |(_, v)| v.paths)
    }
}

/// One row of the Flat list, prepared once per map: its cells' text (the
/// path cut for drawing), its find keys and what a screen reader says.
struct FlatRow {
    text: [String; 8],
    host_key: String,
    template_key: String,
    /// The whole row in words ("api.test GET /a/{id} 3 flows; apps: com.a"):
    /// what a screen reader says and what the focused row shows.
    spoken: String,
    /// The sort keys, made once (the texts above hold the names).
    template: String,
    count: u32,
    worst: (u8, u32),
    errors: u32,
    findings: u32,
}

impl FlatRow {
    fn new(e: &FlatEndpoint) -> Self {
        let m = &e.method;
        let statuses = status_chips(&m.statuses)
            .into_iter()
            .map(|(t, _)| t)
            .collect::<Vec<_>>()
            .join(", ");
        let apps = apps_text(e);
        let spoken = format!(
            "{} {} {} {}; apps: {apps}",
            e.host,
            m.method,
            e.template,
            plural(m.count as usize, "flow")
        );
        FlatRow {
            template: e.template.clone(),
            count: m.count,
            worst: worst_class(&m.statuses),
            errors: m.errors,
            findings: m.findings,
            text: [
                e.host.clone(),
                truncate(&e.template, TEMPLATE_SHOWN),
                m.method.clone(),
                m.count.to_string(),
                statuses,
                m.errors.to_string(),
                m.findings.to_string(),
                apps,
            ],
            host_key: e.host.to_lowercase(),
            template_key: e.template.to_lowercase(),
            spoken,
        }
    }
}

/// The rows of a map, prepared when the map changes, and what the find
/// text shows of them (and the Flat list's order), made again only when
/// the find text or the sort changes.
struct Prepared {
    map: Arc<EndpointMap>,
    /// The tree's nodes, as the map's.
    nodes: Vec<NodePrep>,
    /// The Flat list's rows, as the map's.
    flat: Vec<FlatRow>,
    find: String,
    sort: (FlatSort, bool),
    /// The Flat list's rows shown, in order (indices into `flat`).
    order: Vec<usize>,
}

impl Prepared {
    fn new(map: &Arc<EndpointMap>, find: &str, sort: (FlatSort, bool)) -> Self {
        let mut out = Self {
            map: Arc::clone(map),
            nodes: map
                .nodes
                .iter()
                .map(|n| NodePrep::new(n, map.grouping, None))
                .collect(),
            flat: map.flat.iter().map(FlatRow::new).collect(),
            find: String::new(),
            sort,
            order: Vec::new(),
        };
        out.refilter(find, sort);
        out
    }

    fn refilter(&mut self, find: &str, sort: (FlatSort, bool)) {
        for (np, node) in self.nodes.iter_mut().zip(&self.map.nodes) {
            np.refilter(node, find);
        }
        let rows: Vec<usize> = self
            .flat
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                find.is_empty() || r.host_key.contains(find) || r.template_key.contains(find)
            })
            .map(|(i, _)| i)
            .collect();
        self.order = flat_order(&self.flat, &rows, sort.0, sort.1);
        self.find = find.to_owned();
        self.sort = sort;
    }
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("find", &self.find)
            .field("sort", &self.sort)
            .finish_non_exhaustive()
    }
}

/// What every node of a tree is drawn with.
struct TreeCtx<'a> {
    id: &'a str,
    grouping: MapGrouping,
    finding: bool,
    p: &'a Palette,
}

/// A site's schemes as one text ("http https"; empty for an app).
fn schemes_text(node: &MapNode) -> String {
    node.schemes
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ")
}

/// One top-level node (`siblings` of them); false (and nothing drawn)
/// when none of its rows match.
fn outer_ui(
    ui: &mut Ui,
    c: &TreeCtx,
    node: &MapNode,
    np: &NodePrep,
    siblings: usize,
    action: &mut Option<EndpointsAction>,
) -> bool {
    if np.leaf.is_some() {
        return leaf_ui(ui, c, None, node, np, siblings <= OPEN_HOSTS_UP_TO, action);
    }
    let shown: Vec<usize> = (0..node.children.len())
        .filter(|&i| np.children.get(i).is_some_and(|n| n.paths_shown() > 0))
        .collect();
    let more = if c.finding { 0 } else { node.more_children };
    if shown.is_empty() && more == 0 {
        return false;
    }
    let endpoints: usize = shown
        .iter()
        .filter_map(|&i| np.children.get(i))
        .filter_map(|n| n.leaf.as_ref())
        .map(|(_, v)| v.endpoints)
        .sum();
    let (word, hint) = match node.kind {
        NodeKind::App => ("site", "Show this app's flows in the Flows view"),
        NodeKind::Site => ("app", "Show this site's flows in the Flows view"),
    };
    let facts = format!(
        "{}, {}",
        plural(shown.len() + more, word),
        plural(endpoints, "endpoint")
    );
    let mut state = CollapsingState::load_with_default_open(
        ui.ctx(),
        node_id(c.id, c.grouping, "", &node.name),
        true,
    );
    let job = header_job(ui, &node.name, &[schemes_text(node), facts], c.p);
    let (head, show) = header(ui, &mut state, job, hint);
    if show {
        *action = Some(EndpointsAction::Filter(group_query(
            c.grouping, &node.name, None,
        )));
    }
    let open = node.children.len() <= OPEN_HOSTS_UP_TO;
    state.show_body_indented(&head, ui, |ui| {
        for &i in &shown {
            if let (Some(child), Some(cp)) = (node.children.get(i), np.children.get(i)) {
                leaf_ui(ui, c, Some(&node.name), child, cp, open, action);
            }
        }
        if more > 0 {
            muted(ui, format!("{more} more {word}s not shown"));
        }
    });
    true
}

/// A node holding paths (inside `parent`, or at the top): its header, then
/// its endpoint rows in aligned columns. False (and nothing drawn) when
/// none of its rows match.
fn leaf_ui(
    ui: &mut Ui,
    c: &TreeCtx,
    parent: Option<&str>,
    node: &MapNode,
    np: &NodePrep,
    open: bool,
    action: &mut Option<EndpointsAction>,
) -> bool {
    let Some((prep, view)) = &np.leaf else {
        return false;
    };
    if view.paths == 0 {
        return false;
    }
    // The app and the site its rows filter by (no app where every app is
    // together).
    let (package, host) = match (c.grouping, parent) {
        (MapGrouping::AppSite, Some(app)) => (app, node.name.as_str()),
        (MapGrouping::SiteApp, Some(site)) => (node.name.as_str(), site),
        _ => ("", node.name.as_str()),
    };
    let job = header_job(
        ui,
        &node.name,
        &[schemes_text(node), plural(view.paths, "path")],
        c.p,
    );
    let mut state = CollapsingState::load_with_default_open(
        ui.ctx(),
        node_id(c.id, c.grouping, parent.unwrap_or_default(), &node.name),
        open,
    );
    let hint = if parent.is_some() {
        "Show this app's flows to this site in the Flows view"
    } else {
        "Show this site's flows in the Flows view"
    };
    let (head, show) = header(ui, &mut state, job, hint);
    if show {
        let query = match parent {
            Some(outer) => group_query(c.grouping, outer, Some(&node.name)),
            None => group_query(c.grouping, &node.name, None),
        };
        *action = Some(EndpointsAction::Filter(query));
    }
    state.show_body_indented(&head, ui, |ui| {
        endpoint_rows(
            ui,
            c.id,
            package,
            host,
            &node.paths,
            prep,
            view,
            c.p,
            action,
        );
        if view.more > 0 {
            muted(
                ui,
                format!(
                    "{} more not shown here (the list and the Markdown have them)",
                    view.more
                ),
            );
        }
    });
    true
}

/// What the Flat list is drawn with.
struct FlatCtx<'a> {
    id: &'a str,
    map: &'a EndpointMap,
    prep: &'a Prepared,
    finding: bool,
    /// The find text as shown.
    shown: &'a str,
}

/// The Flat list: a table of one row per endpoint whose column titles sort
/// it. A click on a row, or Enter on its site cell (Tab reaches it) or on
/// the row chosen with the arrows, shows its flows.
fn flat_ui(
    ui: &mut Ui,
    c: &FlatCtx,
    nav: &mut ListNav,
    sort: &mut (FlatSort, bool),
    action: &mut Option<EndpointsAction>,
) {
    let p = theme::palette_of(ui);
    let order = &c.prep.order;
    let filter_of = |i: usize| {
        c.map.flat.get(i).map(|e| {
            EndpointsAction::Filter(filter_query(
                "",
                Some(&e.host),
                Some(&e.method.method),
                Some(&e.template),
            ))
        })
    };
    if c.map.more_flat > 0 && !c.finding {
        muted(ui, format!("{} more endpoints not shown", c.map.more_flat));
    }
    if order.is_empty() {
        ui.add_space(8.0);
        muted(ui, format!("No paths match \"{}\"", c.shown));
        return;
    }
    // The list has the keyboard only while its selected row's cell has the
    // focus: once Tab or a click moves the focus anywhere else, the arrows
    // and Enter go back to whatever has it.
    let cell_of = |row: Option<usize>| {
        row.and_then(|r| order.get(r))
            .map(|&i| flat_row_id(c.id, i))
    };
    let owns = cell_of(nav.selected).is_some_and(|cell| ui.memory(|m| m.has_focus(cell)));
    if nav.focused && !owns {
        nav.release();
    }
    let before = nav.selected;
    // egui also moves the focus on Up and Down; the list moves it itself.
    if nav.focused
        && ui.input(|i| i.key_pressed(egui::Key::ArrowUp) || i.key_pressed(egui::Key::ArrowDown))
    {
        ui.memory_mut(|m| m.move_focus(egui::FocusDirection::None));
    }
    let keys = if nav.focused {
        ui.input_mut(|i| nav.take_keys(i, order.len(), 8))
    } else {
        Default::default()
    };
    // The focus follows the row the keys moved to.
    if nav.selected != before
        && let Some(cell) = cell_of(nav.selected)
    {
        ui.memory_mut(|m| m.request_focus(cell));
    }
    if keys.activate
        && let Some(&i) = nav.selected.and_then(|r| order.get(r))
    {
        *action = filter_of(i);
    }
    let fit = table::fit(ui, &FLAT_COLUMNS);
    let column = FlatSort::ALL
        .iter()
        .position(|k| *k == sort.0)
        .unwrap_or_default();
    if let Some(hint) = table::hidden_sort_hint(&FLAT_COLUMNS, &fit.visible, column) {
        muted(ui, hint);
    }
    let spec = Spec {
        id: Id::unique(("map-flat", c.id)),
        columns: &FLAT_COLUMNS,
        fit: &fit,
        sort: Some((column, sort.1)),
        rows: order.len(),
        keyboard: nav.focused,
        scroll_top: false,
        scroll_bottom: false,
        scroll_row: None,
    };
    let mut cell_action = None;
    let mut focused_row = None;
    let t = table::show_with_hover(
        ui,
        &spec,
        nav,
        |ui, row, col| {
            let Some((i, cells)) = order
                .get(row)
                .and_then(|&i| c.prep.flat.get(i).map(|r| (i, r)))
            else {
                return;
            };
            let text = cells.text.get(col).map_or("", String::as_str);
            let label = ui.add(Label::new(mono(text)).selectable(false).truncate());
            if col == 0 {
                // The row's keyboard stop: Tab reaches it, Enter picks it.
                let r = ui.interact(label.rect, flat_row_id(c.id, i), Sense::click());
                r.widget_info(|| WidgetInfo::labeled(Role::Button, true, &cells.spoken));
                if r.gained_focus() {
                    r.scroll_to_me(None);
                    focused_row = Some(row);
                }
                if r.has_focus() {
                    // The whole row, whatever its cells cut.
                    r.show_tooltip_text(cells.spoken.as_str());
                    ui.painter().rect_stroke(
                        label.rect.expand(2.0),
                        2.0,
                        Stroke::new(1.5, p.accent),
                        egui::StrokeKind::Outside,
                    );
                }
                if r.clicked() {
                    cell_action = filter_of(i);
                }
            }
        },
        |row, col| {
            // The whole of a text that may be cut: the site, the path, the
            // apps.
            let e = order.get(row).and_then(|&i| c.map.flat.get(i))?;
            match col {
                0 => Some(e.host.clone()),
                1 => Some(e.template.clone()),
                7 => Some(apps_text(e)),
                _ => None,
            }
        },
    );
    if let Some(i) = t.header_clicked
        && let Some(&key) = FlatSort::ALL.get(i)
    {
        *sort = if sort.0 == key {
            (key, !sort.1)
        } else {
            (key, key.starts_descending())
        };
    }
    // Only a pointer click on a row counts here: Enter or Space on one of
    // the table's own cells (Tab stops of the shared table) never picks a
    // row; the keyboard's way is the site cell, while it has the focus.
    let pointer = ui.input(|i| i.pointer.any_released());
    if let Some((row, _)) = t.clicked.filter(|_| pointer) {
        nav.click(row, egui::Modifiers::NONE);
        if let Some(&i) = order.get(row) {
            // The keyboard stays with the list through the row's focus.
            ui.memory_mut(|m| m.request_focus(flat_row_id(c.id, i)));
            *action = filter_of(i);
        }
    }
    // A row reached with Tab gives the list the keyboard (while it keeps
    // the focus): the arrows, Page Up and Down, Home and End then move on
    // and scroll.
    if let Some(row) = focused_row {
        nav.click(row, egui::Modifiers::NONE);
    }
    if cell_action.is_some() {
        *action = cell_action;
    }
}

/// How a host's rows fit the width: every chip; one summary chip; or one
/// summary chip with the errors and findings on a second line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fit {
    Full,
    Summary,
    Stacked,
}

/// A host's column widths and row heights for this frame.
struct Columns {
    fit: Fit,
    tag: f32,
    path: f32,
    count: f32,
    chips: f32,
    line: f32,
    note_line: f32,
}

impl Columns {
    fn height(&self, r: &Row) -> f32 {
        if self.fit == Fit::Stacked && !r.notes.is_empty() {
            self.line + self.note_line
        } else {
            self.line
        }
    }
}

/// The fonts of a row.
struct Fonts {
    mono: FontId,
    chip: FontId,
    body: FontId,
}

#[cfg(test)]
thread_local! {
    /// Rows whose text was laid out (the tests check only visible ones are).
    static ROWS_LAID_OUT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Sizes the columns from the host's prepared widths (no row is laid out):
/// the template column takes what's left between `PATH_MIN` and
/// `PATH_MAX`; when even `PATH_MIN` doesn't fit, the chips become one, then
/// the errors and findings move under the path, so their words always show.
fn columns(ui: &Ui, prep: &HostPrep, fonts: &Fonts, width: f32) -> Columns {
    let painter = ui.painter();
    let size = |text: &str, font: &FontId| {
        painter
            .layout_no_wrap(text.to_owned(), font.clone(), Color32::PLACEHOLDER)
            .size()
    };
    let glyph = size("0", &fonts.mono);
    let chip_glyph = size("0", &fonts.chip).x;
    let body_h = size("0", &fonts.body).y;
    let n = |c: usize| c as f32;
    let tag = n(prep.method_chars) * glyph.x + 2.0 * TAG_PAD;
    let count = BAR_FULL + 6.0 + n(prep.count_chars) * glyph.x;
    let all_chips =
        n(prep.chip_chars) * chip_glyph + n(prep.chip_count) * (2.0 * CHIP_PAD + CHIP_GAP);
    let summary = if prep.summary_chars > 0 {
        n(prep.summary_chars) * chip_glyph + 2.0 * CHIP_PAD + CHIP_GAP
    } else {
        0.0
    };
    let notes = prep
        .notes_row
        .and_then(|i| prep.rows.get(i))
        .map_or(0.0, |r| {
            r.notes
                .iter()
                .map(|(t, _)| size(t, &fonts.body).x + GAP)
                .sum()
        });
    let around = ROW_PAD + tag + GAP + GAP + count + GAP + ROW_PAD;
    let (fit, chips, inline_notes) = if around + PATH_MIN + all_chips + notes <= width {
        (Fit::Full, all_chips, notes)
    } else if around + PATH_MIN + summary + notes <= width {
        (Fit::Summary, summary, notes)
    } else {
        (Fit::Stacked, summary, 0.0)
    };
    let path = (n(prep.template_chars) * glyph.x)
        .min(PATH_MAX)
        .min(width - around - chips - inline_notes)
        .max(PATH_MIN);
    Columns {
        fit,
        tag,
        path,
        count,
        chips,
        line: glyph.y + 2.0 * ROW_PAD,
        note_line: body_h + ROW_PAD,
    }
}

/// The rows of one host. Every row's place is known from the prepared
/// sizes; only rows near the visible part are made interactive (one more
/// on each side, so Tab can move on and scroll), and only visible ones are
/// laid out and painted.
#[allow(clippy::too_many_arguments)]
fn endpoint_rows(
    ui: &mut Ui,
    id: &str,
    package: &str,
    host: &str,
    paths: &[PathNode],
    prep: &HostPrep,
    view: &HostView,
    p: &Palette,
    action: &mut Option<EndpointsAction>,
) {
    if view.rows.is_empty() {
        return;
    }
    let fonts = Fonts {
        mono: TextStyle::Monospace.resolve(ui.style()),
        chip: FontId::monospace(TextStyle::Small.resolve(ui.style()).size),
        body: TextStyle::Body.resolve(ui.style()),
    };
    let width = ui.available_width();
    let cols = columns(ui, prep, &fonts, width);
    let top = ui.cursor().min;
    let reach = ui.clip_rect().expand2(vec2(0.0, cols.line + ROW_GAP));
    let mut y = top.y;
    for &ri in &view.rows {
        let Some(r) = prep.rows.get(ri) else {
            continue;
        };
        let rect = Rect::from_min_size(pos2(top.x, y), vec2(width, cols.height(r)));
        y += rect.height() + ROW_GAP;
        if !rect.intersects(reach) {
            continue;
        }
        let Some((path, m)) = paths
            .get(r.path)
            .and_then(|path| path.methods.get(r.method).map(|m| (path, m)))
        else {
            continue;
        };
        let row = ui.interact(
            rect,
            row_id(id, package, host, &path.template, &m.method),
            Sense::click(),
        );
        row.widget_info(|| {
            let mut label = format!(
                "{} {} {}",
                m.method,
                path.template,
                plural(m.count as usize, "flow")
            );
            for (t, _) in r.chips.iter().chain(&r.notes) {
                label.push_str(", ");
                label.push_str(t);
            }
            WidgetInfo::labeled(Role::Button, true, &label)
        });
        if row.gained_focus() {
            row.scroll_to_me(None);
        }
        if row.clicked() {
            *action = Some(row_filter(package, host, path, m));
        }
        if ui.is_rect_visible(rect) {
            let cut = draw_row(ui, rect, &row, r, m.count, prep.busiest, &cols, &fonts, p);
            // A cut template is shown whole on hover and on focus.
            if cut || r.cut {
                if row.has_focus() {
                    row.show_tooltip_text(path.template.as_str());
                } else {
                    row.on_hover_text(path.template.as_str());
                }
            }
        }
    }
    let used = Rect::from_min_max(top, pos2(top.x + width, (y - ROW_GAP).max(top.y)));
    ui.advance_cursor_after_rect(used);
}

/// Paints one row; true when its template didn't fit its column.
#[allow(clippy::too_many_arguments)]
fn draw_row(
    ui: &Ui,
    rect: Rect,
    row: &egui::Response,
    r: &Row,
    count: u32,
    busiest: u32,
    cols: &Columns,
    fonts: &Fonts,
    p: &Palette,
) -> bool {
    #[cfg(test)]
    ROWS_LAID_OUT.with(|n| n.set(n.get() + 1));
    let paint = ui.painter_at(rect);
    let radius = ui.visuals().widgets.inactive.corner_radius;
    if row.hovered() || row.has_focus() {
        paint.rect(
            rect,
            radius,
            p.elevated,
            Stroke::new(1.0, p.border),
            egui::StrokeKind::Inside,
        );
    }
    if row.has_focus() {
        paint.rect_stroke(
            rect.shrink(1.0),
            radius,
            Stroke::new(1.5, p.accent),
            egui::StrokeKind::Inside,
        );
    }
    let mid = rect.top() + cols.line / 2.0;
    let mut x = rect.left() + ROW_PAD;
    // Method tag: the code fill, unlike the row's hover and focus fill.
    let method = paint.layout_no_wrap(r.name.clone(), fonts.mono.clone(), p.text);
    let tag = Rect::from_min_size(
        pos2(x, mid - method.size().y / 2.0 - 2.0),
        vec2(cols.tag, method.size().y + 4.0),
    );
    paint.rect(
        tag,
        radius,
        p.code,
        Stroke::new(1.0, p.border),
        egui::StrokeKind::Inside,
    );
    paint.galley(
        pos2(
            tag.center().x - method.size().x / 2.0,
            mid - method.size().y / 2.0,
        ),
        method,
        p.text,
    );
    x += cols.tag + GAP;
    let path_x = x;
    // Template, cut to its column.
    let mut job = template_job(&r.template, fonts.mono.clone(), p.text, p.muted);
    job.wrap = TextWrapping::truncate_at_width(cols.path);
    let galley = paint.layout_job(job);
    let cut = galley.elided;
    paint.galley(pos2(x, mid - galley.size().y / 2.0), galley, p.text);
    x += cols.path + GAP;
    // Count bar (the host's busiest is full) and number.
    let bar = bar_width(count, busiest, BAR_FULL);
    paint.rect_filled(
        Rect::from_min_size(pos2(x, mid - BAR_HEIGHT / 2.0), vec2(bar, BAR_HEIGHT)),
        BAR_HEIGHT / 2.0,
        p.accent,
    );
    let number = paint.layout_no_wrap(r.count.clone(), fonts.mono.clone(), p.text);
    paint.galley(
        pos2(x + bar + 6.0, mid - number.size().y / 2.0),
        number,
        p.text,
    );
    x += cols.count + GAP;
    // Status chips, or the one summary chip when narrow.
    let chips: Vec<&(String, Tone)> = if cols.fit == Fit::Full {
        r.chips.iter().collect()
    } else {
        r.summary.iter().collect()
    };
    let mut cx = x;
    for (text, tone) in chips {
        let (fill, color) = tone.colors(p);
        let g = paint.layout_no_wrap(text.clone(), fonts.chip.clone(), color);
        let chip = Rect::from_min_size(
            pos2(cx, mid - g.size().y / 2.0 - 2.0),
            vec2(g.size().x + 2.0 * CHIP_PAD, g.size().y + 4.0),
        );
        paint.rect_filled(chip, radius, fill);
        let w = chip.width();
        paint.galley(pos2(cx + CHIP_PAD, mid - g.size().y / 2.0), g, color);
        cx += w + CHIP_GAP;
    }
    x += cols.chips;
    // Errors and findings, in words: inline, or under the path when narrow.
    let (mut nx, note_mid) = if cols.fit == Fit::Stacked {
        (
            path_x,
            rect.top() + cols.line + cols.note_line / 2.0 - ROW_PAD / 2.0,
        )
    } else {
        (x, mid)
    };
    for (text, tone) in &r.notes {
        let color = if *tone == Tone::Bad {
            p.bad_text
        } else {
            p.warn_text
        };
        let g = paint.layout_no_wrap(text.clone(), fonts.body.clone(), color);
        let w = g.size().x;
        paint.galley(pos2(nx, note_mid - g.size().y / 2.0), g, color);
        nx += w + GAP;
    }
    cut
}

/// The Flows filter a row sets.
fn row_filter(package: &str, host: &str, path: &PathNode, m: &MethodNode) -> EndpointsAction {
    EndpointsAction::Filter(filter_query(
        package,
        Some(host),
        Some(&m.method),
        Some(&path.template),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use crate::panels::traffic::{TrafficMode, TrafficView};
    use crate::pickers::Pick;
    use aemu_core::{
        Command, DeviceKind, FlatEndpoint, FlowId, FlowStore, MapNode, NewFlow, NodeKind,
        OffsetDateTime, Protocol, ProxyCommand, StoreLimits, Transport,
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

    /// A site node with `paths`.
    fn site(h: &str, paths: Vec<PathNode>, more_paths: usize) -> MapNode {
        MapNode {
            kind: NodeKind::Site,
            name: h.into(),
            schemes: ["https".to_owned()].into(),
            children: vec![],
            more_children: 0,
            paths,
            more_paths,
        }
    }

    /// An app node holding `children`.
    fn app(name: &str, children: Vec<MapNode>) -> MapNode {
        MapNode {
            kind: NodeKind::App,
            name: name.into(),
            schemes: Default::default(),
            children,
            more_children: 0,
            paths: vec![],
            more_paths: 0,
        }
    }

    /// `com.a` with two hosts (`api.test`: three endpoints, the busiest
    /// 120 flows and one 60; `cdn.test`: one) and `com.b` with one host.
    fn sample_map() -> EndpointMap {
        let method = |m: &str, count: u32| MethodNode {
            method: m.into(),
            count,
            ..MethodNode::default()
        };
        let path = |t: &str, methods| PathNode {
            template: t.into(),
            methods,
        };
        EndpointMap {
            nodes: vec![
                app(
                    "com.a",
                    vec![
                        site(
                            "api.test",
                            vec![
                                path("/v1/users", vec![method("POST", 60)]),
                                path(
                                    "/v1/users/{id}",
                                    vec![method("DELETE", 1), method("GET", 120)],
                                ),
                            ],
                            0,
                        ),
                        site(
                            "cdn.test",
                            vec![path("/logo.png", vec![method("GET", 3)])],
                            0,
                        ),
                    ],
                ),
                app(
                    "com.b",
                    vec![site(
                        "b.test",
                        vec![path("/ping", vec![method("HEAD", 1)])],
                        0,
                    )],
                ),
            ],
            ..EndpointMap::default()
        }
    }

    /// A flat map: `api.test GET /v1/users/{id}` (120 flows, two apps),
    /// `cdn.test GET /logo.png` (3, a 404 and an error) and `b.test HEAD
    /// /ping` (1, one finding, no app known).
    fn flat_map() -> EndpointMap {
        let flat = |host: &str, m: &str, t: &str, count: u32, apps: &[&str]| FlatEndpoint {
            host: host.into(),
            template: t.into(),
            method: MethodNode {
                method: m.into(),
                count,
                statuses: [(200u16, count)].into(),
                ..MethodNode::default()
            },
            apps: apps.iter().map(|a| (*a).to_owned()).collect(),
            more_apps: 0,
        };
        let mut logo = flat("cdn.test", "GET", "/logo.png", 3, &["com.a"]);
        logo.method.statuses = [(200u16, 1u32), (404, 1)].into();
        logo.method.errors = 1;
        let mut ping = flat("b.test", "HEAD", "/ping", 1, &["unknown"]);
        ping.method.findings = 1;
        EndpointMap {
            grouping: MapGrouping::Flat,
            flat: vec![
                flat(
                    "api.test",
                    "GET",
                    "/v1/users/{id}",
                    120,
                    &["com.a", "unknown"],
                ),
                logo,
                ping,
            ],
            ..EndpointMap::default()
        }
    }

    /// The tab grouped as `g` (as a kept view setting brings it back).
    fn grouped_tab(f: &Fixture, g: MapGrouping) -> TrafficView {
        let mut v = tab(f);
        v.restore_ui(&aemu_core::TrafficUi {
            map_grouping: Some(g),
            ..aemu_core::TrafficUi::default()
        });
        v
    }

    /// One click on the text `label` in `ctx` (state such as an open menu
    /// is kept between calls).
    fn click_in(ctx: &egui::Context, v: &mut TrafficView, label: &str) -> Vec<Command> {
        let (_, _, texts) = pass(ctx, v, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let (mut out, _, _) = pass(ctx, v, down);
        out.extend(pass(ctx, v, up).0);
        out
    }

    /// The texts drawn by the view alone, and where.
    fn view_texts_at(
        view: &mut EndpointsView,
        map: &Arc<EndpointMap>,
    ) -> Vec<(String, egui::Rect)> {
        let ctx = egui::Context::default();
        view_pass(&ctx, view, map, vec![]);
        texts_in(&view_pass(&ctx, view, map, vec![]).1)
    }

    /// The order in which `labels` are drawn, top to bottom.
    fn top_of(texts: &[(String, egui::Rect)], label: &str) -> f32 {
        texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .top()
    }

    #[test]
    fn group_by_menu_switches_the_tree_at_once() {
        let f = fixture();
        let mut v = tab(&f);
        let ctx = egui::Context::default();
        pass(&ctx, &mut v, vec![]);
        // The menu shows the choice; picking another rebuilds at once.
        click_in(&ctx, &mut v, "App › Site");
        let (_, _, texts) = pass(&ctx, &mut v, vec![]);
        for label in ["Site › App", "Site", "Flat list"] {
            assert!(texts.iter().any(|(t, _)| t == label), "{label} {texts:?}");
        }
        click_in(&ctx, &mut v, "Site › App");
        pass(&ctx, &mut v, vec![]);
        let texts = pass(&ctx, &mut v, vec![]).2;
        // Site first, the app under it.
        let site = top_of(&texts, "api.test   https   1 app, 2 endpoints");
        let app = top_of(&texts, "com.a   1 path");
        assert!(site < app, "{texts:?}");
        assert!(texts.iter().any(|(t, _)| t == "/users/{id}"), "{texts:?}");
        assert_eq!(
            v.ui_state().map_grouping,
            Some(MapGrouping::SiteApp),
            "the choice is kept"
        );
    }

    #[test]
    fn rows_filter_as_today_in_every_grouping() {
        for (g, want) in [
            (
                MapGrouping::AppSite,
                "package:=com.a host:api.test method:GET path:/users/",
            ),
            (
                MapGrouping::SiteApp,
                "package:=com.a host:api.test method:GET path:/users/",
            ),
            (MapGrouping::Site, "host:api.test method:GET path:/users/"),
            (MapGrouping::Flat, "host:api.test method:GET path:/users/"),
        ] {
            let f = fixture();
            let mut v = grouped_tab(&f, g);
            click(&mut v, "/users/{id}");
            assert_eq!(v.mode(), TrafficMode::Flows, "{g:?}");
            assert_eq!(v.query_text(), want, "{g:?}");
        }
    }

    #[test]
    fn show_flows_of_a_group_names_its_app_and_site() {
        use MapGrouping::*;
        assert_eq!(group_query(AppSite, "com.a", None), "package:=com.a");
        assert_eq!(
            group_query(AppSite, "com.a", Some("api.test")),
            "package:=com.a host:api.test"
        );
        assert_eq!(group_query(SiteApp, "api.test", None), "host:api.test");
        assert_eq!(
            group_query(SiteApp, "api.test", Some("com.a")),
            "package:=com.a host:api.test"
        );
        // The unknown app is a group of its own, filtered as today.
        assert_eq!(
            group_query(SiteApp, "api.test", Some("unknown")),
            "package:=unknown host:api.test"
        );
        assert_eq!(group_query(Site, "api.test", None), "host:api.test");
        assert_eq!(
            group_query(AppSite, "my app", Some("h.test")),
            "package:\"=my app\" host:h.test"
        );
    }

    #[test]
    fn site_and_flat_merge_the_apps() {
        let f = fixture();
        begin(&f.store, "d", 3, "GET", "api.test", "/users/5");
        let mut v = grouped_tab(&f, MapGrouping::Site);
        let texts = texts_of(&mut v);
        assert!(
            texts.iter().any(|t| t == "api.test   https   1 path"),
            "{texts:?}"
        );
        assert!(!texts.iter().any(|t| t.starts_with("com.a")), "{texts:?}");
        // Flat: the apps column names both, unknown on its own.
        let mut v = grouped_tab(&f, MapGrouping::Flat);
        let texts = texts_of(&mut v);
        assert!(texts.iter().any(|t| t == "com.a, unknown"), "{texts:?}");
        // Site › App: unknown is its own group under the site.
        let mut v = grouped_tab(&f, MapGrouping::SiteApp);
        let texts = texts_of(&mut v);
        assert!(texts.iter().any(|t| t == "unknown   1 path"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "com.a   1 path"), "{texts:?}");
    }

    #[test]
    fn flat_list_has_its_columns_and_sorts() {
        let map = Arc::new(flat_map());
        let mut view = EndpointsView::default();
        view.set_grouping(MapGrouping::Flat);
        let texts = view_texts_at(&mut view, &map);
        for title in [
            "Site", "Path", "Method", "Requests", "Statuses", "Errors", "Findings", "Apps",
        ] {
            assert!(texts.iter().any(|(t, _)| t == title), "{title} {texts:?}");
        }
        assert!(
            texts.iter().any(|(t, _)| t == "200 ×1, 404 ×1"),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|(t, _)| t == "com.a, unknown"),
            "{texts:?}"
        );
        // Busiest first.
        let order = |texts: &[(String, egui::Rect)]| {
            let mut sites: Vec<(f32, String)> = ["api.test", "cdn.test", "b.test"]
                .iter()
                .map(|s| (top_of(texts, s), (*s).to_owned()))
                .collect();
            sites.sort_by(|a, b| a.0.total_cmp(&b.0));
            sites.into_iter().map(|s| s.1).collect::<Vec<_>>()
        };
        assert_eq!(order(&texts), ["api.test", "cdn.test", "b.test"]);
        // A click on a title sorts by it; again, the other way.
        let ctx = egui::Context::default();
        view_pass(&ctx, &mut view, &map, vec![]);
        let (_, shapes) = view_pass(&ctx, &mut view, &map, vec![]);
        let at = top_title(&shapes, "Site");
        let [down, up] = table::testing::click_at(at);
        view_pass(&ctx, &mut view, &map, down);
        view_pass(&ctx, &mut view, &map, up);
        view_pass(&ctx, &mut view, &map, vec![]);
        let texts = texts_in(&view_pass(&ctx, &mut view, &map, vec![]).1);
        assert_eq!(order(&texts), ["api.test", "b.test", "cdn.test"]);
        let [down, up] = table::testing::click_at(at);
        view_pass(&ctx, &mut view, &map, down);
        view_pass(&ctx, &mut view, &map, up);
        view_pass(&ctx, &mut view, &map, vec![]);
        let texts = texts_in(&view_pass(&ctx, &mut view, &map, vec![]).1);
        assert_eq!(order(&texts), ["cdn.test", "b.test", "api.test"]);
        // The sort keys on their own.
        let m = flat_map();
        let rows: Vec<FlatRow> = m.flat.iter().map(FlatRow::new).collect();
        let by = |key: FlatSort, desc: bool| {
            flat_order(&rows, &(0..rows.len()).collect::<Vec<_>>(), key, desc)
        };
        assert_eq!(by(FlatSort::Errors, true), [1, 0, 2]);
        assert_eq!(by(FlatSort::Findings, true), [2, 0, 1]);
        assert_eq!(by(FlatSort::Statuses, true), [1, 0, 2]);
        assert_eq!(by(FlatSort::Method, false), [0, 1, 2]);
        assert_eq!(by(FlatSort::Path, false), [1, 2, 0]);
        assert_eq!(by(FlatSort::Apps, false), [1, 0, 2]);
    }

    /// Where the column title `label` is drawn.
    fn top_title(shapes: &[egui::Shape], label: &str) -> egui::Pos2 {
        texts_in(shapes)
            .iter()
            .filter(|(t, _)| t == label)
            .map(|(_, r)| r.center())
            .min_by(|a, b| a.y.total_cmp(&b.y))
            .unwrap_or_else(|| panic!("{label}"))
    }

    #[test]
    fn flat_rows_answer_find_click_and_keyboard() {
        let map = Arc::new(flat_map());
        let mut view = EndpointsView {
            find: "CDN".into(),
            ..EndpointsView::default()
        };
        view.set_grouping(MapGrouping::Flat);
        let texts = view_texts_at(&mut view, &map);
        assert!(texts.iter().any(|(t, _)| t == "/logo.png"), "{texts:?}");
        assert!(!texts.iter().any(|(t, _)| t == "/ping"), "{texts:?}");
        view.find = "nothing".into();
        let texts = view_texts_at(&mut view, &map);
        assert!(
            texts.iter().any(|(t, _)| t == "No paths match \"nothing\""),
            "{texts:?}"
        );
        // A click on a row shows its flows, with no app named.
        view.find.clear();
        let ctx = egui::Context::default();
        view_pass(&ctx, &mut view, &map, vec![]);
        let (_, shapes) = view_pass(&ctx, &mut view, &map, vec![]);
        let at = texts_in(&shapes)
            .into_iter()
            .find(|(t, _)| t == "/logo.png")
            .expect("row")
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let (a, _) = view_pass(&ctx, &mut view, &map, down);
        let (b, _) = view_pass(&ctx, &mut view, &map, up);
        assert_eq!(
            a.or(b),
            Some(EndpointsAction::Filter(
                "host:cdn.test method:GET path:/logo.png".into()
            ))
        );
        // Tab reaches a row's site cell; Enter picks the row.
        let key = |key, pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let ctx = egui::Context::default();
        let mut view = EndpointsView::default();
        view.set_grouping(MapGrouping::Flat);
        view_pass(&ctx, &mut view, &map, vec![]);
        let target = flat_row_id("d", 0);
        let mut reached = false;
        for _ in 0..30 {
            view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Tab, true)]);
            view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Tab, false)]);
            if ctx.memory(|m| m.focused()) == Some(target) {
                reached = true;
                break;
            }
        }
        assert!(reached, "a flat row takes the keyboard focus");
        // The focused row's whole text shows, not only on hover.
        let (_, shapes) = view_pass(&ctx, &mut view, &map, vec![]);
        let texts = texts_in(&shapes);
        let whole = "api.test GET /v1/users/{id} 120 flows; apps: com.a, unknown";
        assert!(texts.iter().any(|(t, _)| t == whole), "{texts:?}");
        let (a, _) = view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Enter, true)]);
        let (b, _) = view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Enter, false)]);
        assert_eq!(
            a.or(b),
            Some(EndpointsAction::Filter(
                "host:api.test method:GET path:/v1/users/".into()
            ))
        );
        // From the focused row the arrows move on (and scroll); Enter picks
        // the row moved to.
        view_pass(&ctx, &mut view, &map, vec![key(egui::Key::ArrowDown, true)]);
        view_pass(
            &ctx,
            &mut view,
            &map,
            vec![key(egui::Key::ArrowDown, false)],
        );
        let (a, _) = view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Enter, true)]);
        let (b, _) = view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Enter, false)]);
        assert_eq!(
            a.or(b),
            Some(EndpointsAction::Filter(
                "host:cdn.test method:GET path:/logo.png".into()
            ))
        );
    }

    #[test]
    fn the_list_keeps_the_keyboard_only_while_a_row_has_the_focus() {
        let map = Arc::new(flat_map());
        let key = |key, pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let rows: Vec<egui::Id> = (0..3).map(|i| flat_row_id("d", i)).collect();
        let focused = |ctx: &egui::Context| ctx.memory(|m| m.focused());
        let tab = |ctx: &egui::Context, view: &mut EndpointsView| {
            view_pass(ctx, view, &map, vec![key(egui::Key::Tab, true)]);
            view_pass(ctx, view, &map, vec![key(egui::Key::Tab, false)]);
        };
        // Tab onto a row, then on until the focus is off the list.
        let ctx = egui::Context::default();
        let mut view = EndpointsView::default();
        view.set_grouping(MapGrouping::Flat);
        view_pass(&ctx, &mut view, &map, vec![]);
        let mut on_row = false;
        for _ in 0..30 {
            tab(&ctx, &mut view);
            if focused(&ctx).is_some_and(|f| rows.contains(&f)) {
                on_row = true;
                break;
            }
        }
        assert!(on_row, "Tab reaches a row");
        assert!(view.nav.focused);
        let mut off = false;
        for _ in 0..10 {
            tab(&ctx, &mut view);
            if focused(&ctx).is_some_and(|f| !rows.contains(&f)) {
                off = true;
                break;
            }
        }
        assert!(off, "Tab moves off the list");
        view_pass(&ctx, &mut view, &map, vec![]);
        assert!(!view.nav.focused, "the list gave the keyboard back");
        let (a, _) = view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Enter, true)]);
        let (b, _) = view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Enter, false)]);
        assert!(
            !matches!(a.or(b), Some(EndpointsAction::Filter(_))),
            "Enter after Tab away picks no row"
        );
        // A row given the keyboard, then a click on another control.
        let ctx = egui::Context::default();
        let mut view = EndpointsView::default();
        view.set_grouping(MapGrouping::Flat);
        view_pass(&ctx, &mut view, &map, vec![]);
        for _ in 0..30 {
            tab(&ctx, &mut view);
            if focused(&ctx).is_some_and(|f| rows.contains(&f)) {
                break;
            }
        }
        assert!(view.nav.focused);
        let (_, shapes) = view_pass(&ctx, &mut view, &map, vec![]);
        let at = texts_in(&shapes)
            .into_iter()
            .find(|(t, _)| t == "All devices")
            .expect("checkbox")
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        view_pass(&ctx, &mut view, &map, down);
        view_pass(&ctx, &mut view, &map, up);
        view_pass(&ctx, &mut view, &map, vec![]);
        assert!(!view.nav.focused, "a click elsewhere takes the keyboard");
        let (a, _) = view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Enter, true)]);
        assert!(
            !matches!(a, Some(EndpointsAction::Filter(_))),
            "Enter after a click elsewhere picks no row"
        );
    }

    #[test]
    fn typing_in_find_takes_the_keyboard_from_the_list() {
        let map = Arc::new(flat_map());
        let ctx = egui::Context::default();
        let mut view = EndpointsView::default();
        view.set_grouping(MapGrouping::Flat);
        view_pass(&ctx, &mut view, &map, vec![]);
        view.nav.click(0, egui::Modifiers::NONE);
        let (_, shapes) = view_pass(&ctx, &mut view, &map, vec![]);
        let at = texts_in(&shapes)
            .into_iter()
            .find(|(t, _)| t == "Path or host")
            .expect("find field")
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        view_pass(&ctx, &mut view, &map, down);
        view_pass(&ctx, &mut view, &map, up);
        assert!(!view.nav.focused, "the list gave the keyboard back");
        let enter = egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let (a, _) = view_pass(&ctx, &mut view, &map, vec![enter]);
        assert_eq!(a, None);
    }

    #[test]
    fn flat_sort_keys_are_made_once_per_row() {
        let map = Arc::new(flat_map());
        WORST_CLASS_CALLS.with(|n| n.set(0));
        let mut prep = Prepared::new(&map, "", (FlatSort::Statuses, true));
        assert_eq!(prep.order, [1, 0, 2]);
        let made = WORST_CLASS_CALLS.with(std::cell::Cell::get);
        assert!(made <= map.flat.len(), "{made} for {} rows", map.flat.len());
        // Another find text or sort uses the kept keys.
        prep.refilter("t", (FlatSort::Statuses, false));
        prep.refilter("", (FlatSort::Apps, true));
        assert_eq!(WORST_CLASS_CALLS.with(std::cell::Cell::get), made);
        assert_eq!(prep.order, [2, 0, 1]);
    }

    #[test]
    fn flat_list_says_what_the_caps_left_out() {
        let mut m = flat_map();
        m.more_flat = 7;
        let mut view = EndpointsView::default();
        view.set_grouping(MapGrouping::Flat);
        let texts = view_texts_at(&mut view, &Arc::new(m));
        assert!(
            texts.iter().any(|(t, _)| t == "7 more endpoints not shown"),
            "{texts:?}"
        );
    }

    #[test]
    fn site_grouping_counts_the_sites_left_out() {
        let mut m = EndpointMap {
            grouping: MapGrouping::Site,
            nodes: vec![site(
                "h.test",
                vec![PathNode {
                    template: "/a".into(),
                    methods: vec![MethodNode {
                        method: "GET".into(),
                        count: 1,
                        ..MethodNode::default()
                    }],
                }],
                0,
            )],
            ..EndpointMap::default()
        };
        m.more_nodes = 4;
        let mut view = EndpointsView::default();
        view.set_grouping(MapGrouping::Site);
        let texts = view_texts_at(&mut view, &Arc::new(m));
        assert!(
            texts.iter().any(|(t, _)| t == "h.test   https   1 path"),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|(t, _)| t == "4 more sites not shown"),
            "{texts:?}"
        );
    }

    #[test]
    fn about_line_says_how_the_map_is_grouped() {
        let texts: Vec<String> = MapGrouping::ALL.iter().map(|g| about_line(*g)).collect();
        assert!(texts[0].starts_with("Endpoints by app, then site."));
        assert!(texts[1].starts_with("Endpoints by site, then the app that connected."));
        assert!(texts[2].starts_with("Endpoints by site, every app together."));
        assert!(texts[3].starts_with("One row per endpoint"));
        // "unknown" is said where apps are shown, never hover-only.
        for t in [&texts[0], &texts[1], &texts[3]] {
            assert!(t.contains("\"unknown\""), "{t}");
        }
        let map = Arc::new(sample_map());
        let mut view = EndpointsView::default();
        let drawn = view_texts(&mut view, &map);
        assert!(drawn.iter().any(|t| *t == texts[0]), "{drawn:?}");
    }

    #[test]
    fn open_and_closed_groups_are_kept_per_grouping() {
        let a = node_id("d", MapGrouping::AppSite, "", "com.a");
        assert_ne!(a, node_id("d", MapGrouping::SiteApp, "", "com.a"));
        assert_ne!(a, node_id("d", MapGrouping::AppSite, "x", "com.a"));
        assert_eq!(a, node_id("d", MapGrouping::AppSite, "", "com.a"));
    }

    #[test]
    fn copy_and_save_follow_the_grouping() {
        let f = fixture();
        let mut v = grouped_tab(&f, MapGrouping::Site);
        click(&mut v, COPY_LIST);
        let text = v.take_copy().expect("copied");
        assert!(
            text.starts_with("api.test (https)\n  GET /users/{id}  2 flows"),
            "{text}"
        );
        let mut v = grouped_tab(&f, MapGrouping::Flat);
        let (_, pick) = click(&mut v, SAVE_MARKDOWN);
        let pick = pick.expect("a picker");
        assert_eq!(
            pick,
            Pick::SaveEndpoints {
                epoch: 1,
                device: Some("d".into()),
                grouping: MapGrouping::Flat,
                filter: None
            }
        );
        let cmds = crate::pickers::commands_for("d", &pick, vec!["/tmp/m.md".into()]);
        assert!(
            matches!(
                cmds.as_slice(),
                [Command::Proxy(ProxyCommand::ExportEndpoints {
                    grouping: MapGrouping::Flat,
                    ..
                })]
            ),
            "{cmds:?}"
        );
    }

    #[test]
    fn another_grouping_is_built_at_once() {
        let mut view = EndpointsView::default();
        let t0 = std::time::Instant::now();
        let scope = ("d".to_owned(), false, 0);
        let mut built = vec![];
        view.map(t0, scope.clone(), 1, |g| {
            built.push(g);
            EndpointMap::default()
        });
        view.set_grouping(MapGrouping::Flat);
        let (_, stale) = view.map(
            t0 + std::time::Duration::from_millis(10),
            scope.clone(),
            1,
            |g| {
                built.push(g);
                EndpointMap::default()
            },
        );
        assert!(!stale);
        assert_eq!(built, [MapGrouping::AppSite, MapGrouping::Flat]);
        // Then the same once-a-second rule as before.
        let (_, stale) = view.map(t0 + std::time::Duration::from_millis(20), scope, 2, |g| {
            built.push(g);
            EndpointMap::default()
        });
        assert!(stale);
        assert_eq!(built.len(), 2);
    }

    /// One pass of the view alone in a tall window: its action and the
    /// shapes drawn.
    fn view_pass(
        ctx: &egui::Context,
        view: &mut EndpointsView,
        map: &Arc<EndpointMap>,
        events: Vec<egui::Event>,
    ) -> (Option<EndpointsAction>, Vec<egui::Shape>) {
        view_pass_sized(ctx, view, map, events, (1400.0, 12_000.0))
    }

    /// One pass of the view alone in a window of `size`.
    fn view_pass_sized(
        ctx: &egui::Context,
        view: &mut EndpointsView,
        map: &Arc<EndpointMap>,
        events: Vec<egui::Event>,
        size: (f32, f32),
    ) -> (Option<EndpointsAction>, Vec<egui::Shape>) {
        let mut action = None;
        let mut every = false;
        let mut input = table::testing::input(size, events);
        input.focused = true;
        let mut output = ctx.run_ui(input, |ui| {
            action = view.ui(ui, "d", map, &mut every).or(action.take());
        });
        output.textures_delta.clear();
        (action, output.shapes.into_iter().map(|c| c.shape).collect())
    }

    fn view_texts(view: &mut EndpointsView, map: &Arc<EndpointMap>) -> Vec<String> {
        let ctx = egui::Context::default();
        view_pass(&ctx, view, map, vec![]);
        view_pass(&ctx, view, map, vec![])
            .1
            .into_iter()
            .filter_map(|s| match s {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn map_shows_only_flows_matching_the_filter() {
        let f = fixture();
        let mut v = tab(&f);
        v.set_query("host:cdn.test");
        let texts = texts_of(&mut v);
        assert!(texts.iter().any(|t| t == "/logo.png"), "{texts:?}");
        assert!(!texts.iter().any(|t| t == "/users/{id}"), "{texts:?}");
        assert!(!texts.iter().any(|t| t.contains("api.test")), "{texts:?}");
        // The device scope still applies: every device's matching rows.
        v.set_query("method:get");
        v.set_all_devices(true);
        let texts = texts_of(&mut v);
        assert!(texts.iter().any(|t| t == "/logo.png"), "{texts:?}");
        assert!(texts.iter().any(|t| t.starts_with("com.e")), "{texts:?}");
        assert!(texts.iter().any(|t| t == "/users/{id}"), "{texts:?}");
        v.set_query("-host:e.test");
        let texts = texts_of(&mut v);
        assert!(!texts.iter().any(|t| t.starts_with("com.e")), "{texts:?}");
    }

    #[test]
    fn map_rebuilds_when_the_query_changes() {
        let f = fixture();
        let mut v = tab(&f);
        let ctx = egui::Context::default();
        let texts = |ctx: &egui::Context, v: &mut TrafficView| -> Vec<String> {
            pass(ctx, v, vec![]);
            pass(ctx, v, vec![]).2.into_iter().map(|t| t.0).collect()
        };
        let all = texts(&ctx, &mut v);
        assert!(all.iter().any(|t| t == "/users/{id}"), "{all:?}");
        // At once, well within the second the map waits for new data.
        v.set_query("host:cdn.test");
        let narrow = texts(&ctx, &mut v);
        assert!(!narrow.iter().any(|t| t == "/users/{id}"), "{narrow:?}");
        assert!(narrow.iter().any(|t| t == "/logo.png"), "{narrow:?}");
        v.set_query("");
        let again = texts(&ctx, &mut v);
        assert!(again.iter().any(|t| t == "/users/{id}"), "{again:?}");
        // A new flow still waits its second.
        begin(&f.store, "d", 1, "GET", "new.test", "/fresh");
        let late = texts(&ctx, &mut v);
        assert!(!late.iter().any(|t| t == "/fresh"), "{late:?}");
    }

    #[test]
    fn endpoint_row_click_sets_the_filter() {
        let f = fixture();
        let mut v = tab(&f);
        let texts = texts_of(&mut v);
        assert!(texts.iter().any(|t| t == "/users/{id}"), "{texts:?}");
        assert!(texts.iter().any(|t| t.starts_with("com.a")), "{texts:?}");
        assert!(
            !texts.iter().any(|t| t.contains("e.test")),
            "device e left out: {texts:?}"
        );
        // The GET row comes first (methods by name); a click on its path,
        // not on a button, picks the row.
        click(&mut v, "/users/{id}");
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert_eq!(
            v.query_text(),
            "package:=com.a host:api.test method:GET path:/users/"
        );
        assert_eq!(v.visible("d").len(), 2);
        // The filters as the view makes them.
        assert_eq!(
            filter_query("com.a", Some("h.test"), None, None),
            "package:=com.a host:h.test"
        );
        assert_eq!(
            filter_query("my app", Some("h.test"), Some("GET"), Some("/{id}")),
            "package:\"=my app\" host:h.test method:GET"
        );
        assert_eq!(path_prefix("/a/b"), Some("/a/b"));
        assert_eq!(path_prefix("/a/{id}/c"), Some("/a/"));
        assert_eq!(path_prefix("/{id}"), None);
    }

    #[test]
    fn endpoint_row_answers_the_keyboard() {
        let map = Arc::new(sample_map());
        let mut view = EndpointsView::default();
        let ctx = egui::Context::default();
        view_pass(&ctx, &mut view, &map, vec![]);
        view_pass(&ctx, &mut view, &map, vec![]);
        // Tab reaches the first row; Enter on it picks it.
        let key = |key, pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let row = row_id("d", "com.a", "api.test", "/v1/users", "POST");
        let mut reached = false;
        for _ in 0..20 {
            view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Tab, true)]);
            view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Tab, false)]);
            if ctx.memory(|m| m.focused()) == Some(row) {
                reached = true;
                break;
            }
        }
        assert!(reached, "the row takes the keyboard focus");
        let (a, _) = view_pass(&ctx, &mut view, &map, vec![key(egui::Key::Enter, true)]);
        assert_eq!(
            a,
            Some(EndpointsAction::Filter(
                "package:=com.a host:api.test method:POST path:/v1/users".into()
            ))
        );
    }

    #[test]
    fn placeholders_are_muted_segments() {
        let (text, quiet) = (egui::Color32::WHITE, egui::Color32::GRAY);
        let parts = |template: &str| {
            let job = template_job(template, egui::FontId::monospace(13.0), text, quiet);
            assert_eq!(job.text, template);
            job.sections
                .iter()
                .map(|s| {
                    (
                        job.text[s.byte_range.start.0..s.byte_range.end.0].to_owned(),
                        s.format.color,
                    )
                })
                .collect::<Vec<_>>()
        };
        let own = |v: Vec<(&str, egui::Color32)>| {
            v.into_iter()
                .map(|(s, c)| (s.to_owned(), c))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            parts("/v1/users/{id}/x"),
            own(vec![("/v1/users/", text), ("{id}", quiet), ("/x", text)])
        );
        // Several kinds (side by side they share one section), and a brace
        // a cut left open.
        assert_eq!(
            parts("/{uuid}/{redacted}{id}/a/{i…"),
            own(vec![
                ("/", text),
                ("{uuid}", quiet),
                ("/", text),
                ("{redacted}{id}", quiet),
                ("/a/{i…", text)
            ])
        );
        assert_eq!(parts("/plain"), own(vec![("/plain", text)]));
    }

    #[test]
    fn status_chips_by_class_with_counts() {
        let of = |pairs: &[(u16, u32)]| pairs.iter().copied().collect::<BTreeMap<u16, u32>>();
        let chips = |v: &[(&str, Tone)]| {
            v.iter()
                .map(|(s, t)| ((*s).to_owned(), *t))
                .collect::<Vec<_>>()
        };
        // Three or fewer statuses: one chip each.
        assert_eq!(
            status_chips(&of(&[(200, 118), (404, 2)])),
            chips(&[("200 ×118", Tone::Ok), ("404 ×2", Tone::Warn)])
        );
        assert_eq!(
            status_chips(&of(&[(301, 1), (500, 3), (999, 1)])),
            chips(&[
                ("301 ×1", Tone::Neutral),
                ("500 ×3", Tone::Bad),
                ("999 ×1", Tone::Neutral)
            ])
        );
        // More: one chip per class, summed.
        assert_eq!(
            status_chips(&of(&[
                (0, 1),
                (101, 1),
                (200, 5),
                (201, 1),
                (204, 2),
                (403, 1),
                (503, 4)
            ])),
            chips(&[
                ("1xx ×1", Tone::Neutral),
                ("2xx ×8", Tone::Ok),
                ("4xx ×1", Tone::Warn),
                ("5xx ×4", Tone::Bad),
                ("other ×1", Tone::Neutral)
            ])
        );
        assert!(status_chips(&BTreeMap::new()).is_empty());
        // Errors and findings are words.
        let m = MethodNode {
            method: "GET".into(),
            count: 3,
            errors: 1,
            findings: 2,
            ..MethodNode::default()
        };
        assert_eq!(
            notes(&m),
            vec![
                ("1 error".to_owned(), Tone::Bad),
                ("2 findings".to_owned(), Tone::Warn)
            ]
        );
        assert!(notes(&MethodNode::default()).is_empty());
    }

    #[test]
    fn count_bar_scales_to_the_busiest_endpoint() {
        assert_eq!(bar_width(120, 120, 80.0), 80.0);
        assert_eq!(bar_width(60, 120, 80.0), 40.0);
        // A single flow among many still shows.
        assert_eq!(bar_width(1, 10_000, 80.0), BAR_MIN);
        assert_eq!(bar_width(0, 0, 80.0), BAR_MIN);
        assert!(bar_width(u32::MAX, 1, 80.0) <= 80.0);
        // Drawn: the busiest of `api.test` (120) is full, 60 is half, and
        // `cdn.test`'s only endpoint (3) is full in its own host.
        let map = Arc::new(sample_map());
        let mut view = EndpointsView::default();
        let ctx = egui::Context::default();
        view_pass(&ctx, &mut view, &map, vec![]);
        let (_, shapes) = view_pass(&ctx, &mut view, &map, vec![]);
        let bars: Vec<f32> = shapes
            .iter()
            .filter_map(|s| match s {
                egui::Shape::Rect(r) if (r.rect.height() - BAR_HEIGHT).abs() < 0.01 => {
                    Some(r.rect.width())
                }
                _ => None,
            })
            .collect();
        let near = |w: f32| bars.iter().filter(|b| (**b - w).abs() < 0.01).count();
        assert_eq!(near(BAR_FULL), 3, "{bars:?}");
        assert_eq!(near(BAR_FULL / 2.0), 1, "{bars:?}");
        assert_eq!(near(BAR_MIN), 1, "{bars:?}");
    }

    #[test]
    fn find_a_path_filters_rows_and_hides_empty_hosts() {
        let map = Arc::new(sample_map());
        let mut view = EndpointsView {
            find: "USERS".into(),
            ..EndpointsView::default()
        };
        let texts = view_texts(&mut view, &map);
        assert!(texts.iter().any(|t| t == "/v1/users/{id}"), "{texts:?}");
        // The headers count what matches.
        assert!(
            texts.iter().any(|t| t == "com.a   1 site, 3 endpoints"),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|t| t == "api.test   https   2 paths"),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t.starts_with("com.a")), "{texts:?}");
        assert!(!texts.iter().any(|t| t.contains("logo")), "{texts:?}");
        assert!(!texts.iter().any(|t| t.contains("cdn.test")), "{texts:?}");
        assert!(!texts.iter().any(|t| t.contains("com.b")), "{texts:?}");
        // By host too.
        view.find = "cdn".into();
        let texts = view_texts(&mut view, &map);
        assert!(texts.iter().any(|t| t == "/logo.png"), "{texts:?}");
        assert!(!texts.iter().any(|t| t.contains("users")), "{texts:?}");
        // The map itself is untouched.
        assert_eq!(*map, sample_map());
    }

    #[test]
    fn no_match_says_so() {
        let map = Arc::new(sample_map());
        let mut view = EndpointsView {
            find: "nothing".into(),
            ..EndpointsView::default()
        };
        let texts = view_texts(&mut view, &map);
        assert!(
            texts.iter().any(|t| t == "No paths match \"nothing\""),
            "{texts:?}"
        );
        assert!(!texts.iter().any(|t| t.starts_with("com.a")), "{texts:?}");
    }

    #[test]
    fn an_empty_map_says_why_the_buttons_are_off() {
        let mut view = EndpointsView::default();
        let texts = view_texts(&mut view, &Arc::new(EndpointMap::default()));
        assert!(texts.iter().any(|t| t == EMPTY_LINE), "{texts:?}");
        assert!(texts.iter().any(|t| t == EXPORT_OFF_LINE), "{texts:?}");
    }

    #[test]
    fn many_templates_are_capped_with_a_note() {
        let paths = (0..DRAWN_TEMPLATES + 5)
            .map(|i| PathNode {
                template: format!("/p{i}"),
                methods: vec![MethodNode {
                    method: "GET".into(),
                    count: 1,
                    ..MethodNode::default()
                }],
            })
            .collect();
        let map = Arc::new(one_host(paths, 2));
        let mut view = EndpointsView::default();
        let texts = view_texts(&mut view, &map);
        assert!(
            texts.iter().any(|t| t.starts_with("7 more not shown here")),
            "{texts:?}"
        );
    }

    /// `com.a` with one host `h.test` of `paths`.
    fn one_host(paths: Vec<PathNode>, more_paths: usize) -> EndpointMap {
        EndpointMap {
            nodes: vec![app("com.a", vec![site("h.test", paths, more_paths)])],
            ..EndpointMap::default()
        }
    }

    fn texts_in(shapes: &[egui::Shape]) -> Vec<(String, egui::Rect)> {
        shapes
            .iter()
            .filter_map(|s| match s {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn only_visible_rows_are_laid_out() {
        // 250 templates with 8 methods each: 2,000 rows in one open host.
        let methods = [
            "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE",
        ];
        let paths = (0..250)
            .map(|i| PathNode {
                template: format!("/items/{i}/{{id}}"),
                methods: methods
                    .iter()
                    .map(|m| MethodNode {
                        method: (*m).into(),
                        count: 1 + i,
                        statuses: [(200u16, 1u32), (404, 1)].into(),
                        errors: 1,
                        findings: 1,
                    })
                    .collect(),
            })
            .collect();
        let map = Arc::new(one_host(paths, 0));
        let mut view = EndpointsView::default();
        let ctx = egui::Context::default();
        let size = (1400.0, 900.0);
        view_pass_sized(&ctx, &mut view, &map, vec![], size);
        ROWS_LAID_OUT.with(|n| n.set(0));
        let (_, shapes) = view_pass_sized(&ctx, &mut view, &map, vec![], size);
        let laid_out = ROWS_LAID_OUT.with(std::cell::Cell::get);
        let rows = texts_in(&shapes)
            .iter()
            .filter(|(t, _)| t.starts_with("/items/"))
            .count();
        assert!(rows > 10, "rows drawn: {rows}");
        assert_eq!(laid_out, rows, "only the rows drawn are laid out");
        assert!(laid_out < 60, "{laid_out} of 2,000 rows laid out");
        // The prepared rows are kept while the map is the same.
        let before = view.rows.as_ref().map(|r| Arc::as_ptr(&r.map));
        view_pass_sized(&ctx, &mut view, &map, vec![], size);
        assert_eq!(view.rows.as_ref().map(|r| Arc::as_ptr(&r.map)), before);
    }

    #[test]
    fn narrow_rows_keep_the_error_and_finding_words() {
        let paths = vec![PathNode {
            template: "/v1/a/rather/long/template/{id}/with/more/segments".into(),
            methods: vec![MethodNode {
                method: "OPTIONS".into(),
                count: 125,
                statuses: [(200u16, 118u32), (302, 2), (404, 2), (503, 3)].into(),
                errors: 1,
                findings: 2,
            }],
        }];
        let map = Arc::new(one_host(paths, 0));
        // Wide: every chip, the words on the row.
        let mut view = EndpointsView::default();
        let ctx = egui::Context::default();
        view_pass_sized(&ctx, &mut view, &map, vec![], (1400.0, 900.0));
        let (_, shapes) = view_pass_sized(&ctx, &mut view, &map, vec![], (1400.0, 900.0));
        let wide = texts_in(&shapes);
        assert!(wide.iter().any(|(t, _)| t == "2xx ×118"), "{wide:?}");
        // Narrow: one summary chip (the worst class) and the words, whole
        // and inside the window.
        let mut view = EndpointsView::default();
        let ctx = egui::Context::default();
        view_pass_sized(&ctx, &mut view, &map, vec![], (500.0, 900.0));
        let (_, shapes) = view_pass_sized(&ctx, &mut view, &map, vec![], (500.0, 900.0));
        let narrow = texts_in(&shapes);
        assert!(narrow.iter().any(|(t, _)| t == "5xx ×3"), "{narrow:?}");
        assert!(!narrow.iter().any(|(t, _)| t == "2xx ×118"), "{narrow:?}");
        for word in ["1 error", "2 findings"] {
            let (_, at) = narrow
                .iter()
                .find(|(t, _)| t == word)
                .unwrap_or_else(|| panic!("{word} in {narrow:?}"));
            assert!(at.right() <= 500.0, "{word} at {at:?}");
        }
        // The summary chip on its own.
        assert_eq!(
            summary_chip(&[(200u16, 5u32), (404, 2)].into()),
            Some(("4xx ×2".to_owned(), Tone::Warn))
        );
        assert_eq!(
            summary_chip(&[(200u16, 5u32)].into()),
            Some(("2xx ×5".to_owned(), Tone::Ok))
        );
        assert_eq!(summary_chip(&BTreeMap::new()), None);
    }

    #[test]
    fn bars_keep_the_hosts_scale_while_finding() {
        let map = Arc::new(sample_map());
        let bars = |find: &str| {
            let mut view = EndpointsView {
                find: find.into(),
                ..EndpointsView::default()
            };
            let ctx = egui::Context::default();
            view_pass(&ctx, &mut view, &map, vec![]);
            let (_, shapes) = view_pass(&ctx, &mut view, &map, vec![]);
            shapes
                .iter()
                .filter_map(|s| match s {
                    egui::Shape::Rect(r) if (r.rect.height() - BAR_HEIGHT).abs() < 0.01 => {
                        Some(r.rect.width())
                    }
                    _ => None,
                })
                .collect::<Vec<f32>>()
        };
        // `/v1/users` (POST, 60) alone is still half of the host's 120.
        let found = bars("v1/users");
        assert!(
            found.iter().any(|w| (w - BAR_FULL / 2.0).abs() < 0.01),
            "{found:?}"
        );
        let only = bars("users/{id}");
        assert!(
            !only.iter().any(|w| (w - BAR_FULL / 2.0).abs() < 0.01),
            "{only:?}"
        );
    }

    #[test]
    fn empty_names_add_no_filter_token() {
        assert_eq!(
            filter_query("", Some(""), Some(""), Some("/a/{id}")),
            "path:/a/"
        );
        assert_eq!(
            filter_query("com.a", Some(""), None, None),
            "package:=com.a"
        );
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
                device: Some("d".into()),
                grouping: MapGrouping::AppSite,
                filter: None
            }
        );
        assert!(pick.is_traffic());
        let cmds = crate::pickers::commands_for("d", &pick, vec!["/tmp/m.md".into()]);
        assert!(
            matches!(
                cmds.as_slice(),
                [Command::Proxy(ProxyCommand::ExportEndpoints { epoch: 1, device: Some(d), grouping: MapGrouping::AppSite, filter: None, dest })]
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
        let scope = ("d".to_owned(), false, 0);
        let mut builds = 0;
        let build = |n: &mut i32| {
            *n += 1;
            aemu_core::EndpointMap::default()
        };
        let (_, stale) = view.map(t0, scope.clone(), 1, |_| build(&mut builds));
        assert!(!stale);
        // Data changed 100 ms later: the old map stays, a repaint is due.
        let (_, stale) = view.map(
            t0 + std::time::Duration::from_millis(100),
            scope.clone(),
            2,
            |_| build(&mut builds),
        );
        assert!(stale);
        let (_, stale) = view.map(
            t0 + std::time::Duration::from_millis(500),
            scope.clone(),
            2,
            |_| build(&mut builds),
        );
        assert!(stale);
        assert_eq!(builds, 1);
        let (_, stale) = view.map(
            t0 + std::time::Duration::from_millis(1100),
            scope.clone(),
            2,
            |_| build(&mut builds),
        );
        assert!(!stale);
        assert_eq!(builds, 2);
        // The same data again: no build.
        view.map(
            t0 + std::time::Duration::from_secs(5),
            scope.clone(),
            2,
            |_| build(&mut builds),
        );
        assert_eq!(builds, 2);
        // Another scope is built at once.
        view.map(
            t0 + std::time::Duration::from_millis(5100),
            ("d".to_owned(), true, 0),
            2,
            |_| build(&mut builds),
        );
        view.map(
            t0 + std::time::Duration::from_millis(5200),
            ("e".to_owned(), true, 0),
            2,
            |_| build(&mut builds),
        );
        assert_eq!(builds, 4);
        // So is another filter.
        view.map(
            t0 + std::time::Duration::from_millis(5300),
            ("e".to_owned(), true, 1),
            2,
            |_| build(&mut builds),
        );
        assert_eq!(builds, 5);
    }
}
