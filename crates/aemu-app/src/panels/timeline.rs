//! Traffic and Logcat together: the Timeline view of the Traffic tab (one
//! app's flows, its Logcat app events and the user's own actions from the
//! Device tab and app detail, in time order), and the filters "Show Logcat
//! around this" and "Show traffic before this crash" set.
//!
//! Each tab keeps its own clock: Logcat times are the device's local time,
//! flow times this computer's. The device's clock (`DeviceClock`, read once
//! per device run) turns one into the other. Log lines carry no year: a
//! line is taken to be from this year unless that would put it more than
//! half a year ahead, then from last year (a December line read in January).

use super::list_row;
use crate::widgets::{muted, truncate};
use aemu_core::{
    AFTER_CRASH, AROUND, BEFORE_CRASH, DeviceClock, FlowId, FlowSummary, MAX_TIMELINE,
    OffsetDateTime, TimelineItem, host_time_of, log_time_of, merge_timeline, parse_log_time_ms,
    query_time, sanitize_line, valid_package_name,
};
use egui::{Label, RichText, ScrollArea, Ui};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

/// The timeline is built again at most this often.
pub const REBUILD_EVERY: Duration = Duration::from_secs(1);
/// A log time further ahead than this (in seconds) is last year's.
const HALF_YEAR_SECS: i64 = 183 * 86_400;
/// Most apps the picker offers.
const MAX_APPS: usize = 200;
/// Characters of a path or an event's text in a row.
const ROW_TEXT: usize = 200;

/// Shown over the timeline while Logcat isn't running.
pub const START_LOGCAT_LINE: &str = "Start Logcat to add app events";
/// The button next to it.
pub const START_LOGCAT: &str = "Start Logcat";

/// What kind of app event a Logcat line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerKind {
    Started,
    Ended,
    Crash,
    Anr,
}

impl MarkerKind {
    /// The word the row shows (with its colour).
    pub fn word(self) -> &'static str {
        match self {
            MarkerKind::Started => "Process started",
            MarkerKind::Ended => "Process ended",
            MarkerKind::Crash => "Crash",
            MarkerKind::Anr => "ANR",
        }
    }

    fn color(self, p: &crate::theme::Palette) -> egui::Color32 {
        match self {
            MarkerKind::Started => p.ok,
            MarkerKind::Ended => p.muted,
            MarkerKind::Crash => p.bad,
            MarkerKind::Anr => p.warn,
        }
    }
}

/// One app event from the Logcat buffer (plain text already).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogMarker {
    /// The line's number in the Logcat buffer.
    pub seq: u64,
    pub kind: MarkerKind,
    /// The app it is about (device text, not checked).
    pub app: String,
    /// The line's Logcat time, `MM-DD HH:MM:SS.mmm` (device-local).
    pub time: String,
    pub text: String,
}

/// One row of the timeline, ready to draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimelineRow {
    Flow {
        id: FlowId,
        /// `HH:MM:SS.mmm`, this computer's local time.
        time: String,
        method: String,
        path: String,
        status: String,
    },
    Marker {
        seq: u64,
        kind: MarkerKind,
        time: String,
        text: String,
    },
    /// One of the user's own actions (D7.5): Doze, App Standby, a network
    /// change, a route started or stopped.
    Action {
        id: u64,
        /// `HH:MM:SS.mmm`, this computer's local time.
        time: String,
        text: String,
    },
}

/// The word an action row shows before its text.
pub const ACTION_WORD: &str = "Action";

/// What a marker of ours says.
pub fn action_text(what: &aemu_core::MarkerKind) -> String {
    use aemu_core::MarkerKind as K;
    match what {
        K::DozeOn => "Entered Doze".into(),
        K::DozeOff => "Left Doze".into(),
        K::StandbyOn(pkg) => format!(
            "Made {} inactive (App Standby)",
            sanitize_line(&truncate(pkg, ROW_TEXT), false)
        ),
        K::StandbyOff(pkg) => format!(
            "Made {} active",
            sanitize_line(&truncate(pkg, ROW_TEXT), false)
        ),
        K::NetSpeed => "Network speed changed".into(),
        K::NetDelay => "Network delay changed".into(),
        K::RouteStarted => "Route started".into(),
        K::RouteStopped => "Route stopped".into(),
    }
}

/// Whether the action `what` belongs on `app`'s timeline: App Standby
/// only on its own app's, the rest (they change the whole device) on
/// every app's.
fn action_for(what: &aemu_core::MarkerKind, app: &str) -> bool {
    use aemu_core::MarkerKind as K;
    match what {
        K::StandbyOn(pkg) | K::StandbyOff(pkg) => pkg == app,
        _ => true,
    }
}

/// The time of day of `at_ms` (Unix milliseconds) in this computer's local
/// time, `HH:MM:SS.mmm` (24-hour).
fn time_of_ms(at_ms: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(at_ms) * 1_000_000)
        .map(time_of_day)
        .unwrap_or_default()
}

/// What the Timeline view asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineAction {
    /// Show this flow in Flows.
    ShowFlow(FlowId),
    /// Show this line (by number) in Logcat.
    ShowLine(u64),
    StartLogcat,
    /// Read the device's clock again (it failed).
    ReadClock,
}

/// The instant on this computer of the Logcat time `log_ms` (as
/// [`parse_log_time_ms`] counts) read at `now`: in this year, or in the
/// last one when this year's would be more than half a year ahead.
pub fn host_time_of_log(
    log_ms: u64,
    now: OffsetDateTime,
    clock: DeviceClock,
) -> Option<OffsetDateTime> {
    let year = now.year();
    match host_time_of(log_ms, year, clock) {
        Some(t) if (t - now).whole_seconds() <= HALF_YEAR_SECS => Some(t),
        _ => host_time_of(log_ms, year.checked_sub(1)?, clock),
    }
}

/// `name` as an app for a filter: a valid package name (a process's
/// `:service` part dropped), never `unknown`.
pub fn filter_app(name: &str) -> Option<&str> {
    let name = name.split(':').next().unwrap_or(name);
    (name != "unknown" && valid_package_name(name)).then_some(name)
}

/// The Logcat query of "Show Logcat around this": the flow's app when it is
/// known, and [`AROUND`] each side of it in the device's time.
pub fn logcat_around_query(flow: &FlowSummary, clock: DeviceClock) -> String {
    let from = log_time_of(flow.started - AROUND, clock);
    let to = log_time_of(flow.started + AROUND, clock);
    with_app(
        flow.package.as_deref().and_then(filter_app),
        &format!("after:\"{from}\" before:\"{to}\""),
    )
}

/// `package:<app> ` (when there is one) before `rest`, for a Logcat query.
fn with_app(app: Option<&str>, rest: &str) -> String {
    match app {
        Some(app) => format!("package:{app} {rest}"),
        None => rest.to_owned(),
    }
}

/// The traffic query of "Show traffic before this crash": `app` when known,
/// from [`BEFORE_CRASH`] before `at` to [`AFTER_CRASH`] after it, in this
/// computer's local time (the Time column's).
pub fn traffic_before_query(app: Option<&str>, at: OffsetDateTime) -> String {
    let from = query_time(at - BEFORE_CRASH);
    let to = query_time(at + AFTER_CRASH);
    let rest = format!("after:\"{from}\" before:\"{to}\"");
    // The app's whole name (`package:=`), as the App picker writes it.
    match app.and_then(filter_app) {
        Some(app) => format!("{} {rest}", super::traffic_filters::package_token(app)),
        None => rest,
    }
}

/// The time of day of `t` in this computer's local time, `HH:MM:SS.mmm`.
pub(crate) fn time_of_day(t: OffsetDateTime) -> String {
    let stamp = query_time(t);
    match stamp.split_once(' ') {
        Some((_, time)) => time.to_owned(),
        None => stamp,
    }
}

/// Unix milliseconds of `t`.
fn unix_ms(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

/// Whether the process or app `name` is `app` or one of its processes.
fn is_app(name: &str, app: &str) -> bool {
    name == app
        || name
            .strip_prefix(app)
            .is_some_and(|rest| rest.starts_with(':'))
}

/// The apps with flows on `device` (as filters take them), sorted, at most
/// [`MAX_APPS`].
fn apps_of(flows: &[FlowSummary], device: &str) -> Vec<String> {
    flows
        .iter()
        .filter(|f| f.device == device)
        .filter_map(|f| f.package.as_deref().and_then(filter_app))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_APPS)
        .map(str::to_owned)
        .collect()
}

/// The rows of `app`'s timeline on `device`: its flows and (with the
/// device's clock) its app events, oldest first, at most the newest
/// [`MAX_TIMELINE`].
#[cfg(test)]
pub fn build_rows(
    flows: &[FlowSummary],
    device: &str,
    app: &str,
    markers: &[LogMarker],
    clock: Option<DeviceClock>,
    now: OffsetDateTime,
) -> Vec<TimelineRow> {
    build_rows_where(flows, &|_| true, device, app, markers, &[], clock, now)
}

/// [`build_rows`] with only the flows `keep` takes (the Flows filter) and
/// the device's own `actions`; the app events and actions are never
/// filtered.
#[allow(clippy::too_many_arguments)]
fn build_rows_where(
    flows: &[FlowSummary],
    keep: &dyn Fn(&FlowSummary) -> bool,
    device: &str,
    app: &str,
    markers: &[LogMarker],
    actions: &[aemu_core::Marker],
    clock: Option<DeviceClock>,
    now: OffsetDateTime,
) -> Vec<TimelineRow> {
    let by_flow: HashMap<FlowId, &FlowSummary> = flows
        .iter()
        .filter(|f| {
            keep(f)
                && f.device == device
                && f.package
                    .as_deref()
                    .and_then(filter_app)
                    .is_some_and(|p| p == app)
        })
        .map(|f| (f.id, f))
        .collect();
    let by_line: HashMap<u64, (&LogMarker, OffsetDateTime)> = match clock {
        Some(clock) => markers
            .iter()
            .filter(|m| is_app(&m.app, app))
            .filter_map(|m| {
                let ms = parse_log_time_ms(&m.time)?;
                Some((m.seq, (m, host_time_of_log(ms, now, clock)?)))
            })
            .collect(),
        None => HashMap::new(),
    };
    // Negated times: the merge keeps the first ones, so these are the
    // newest; turned round afterwards.
    let mut flow_times: Vec<(FlowId, i64)> = by_flow
        .values()
        .map(|f| (f.id, unix_ms(f.started).saturating_neg()))
        .collect();
    // Same times stay in id and line order.
    flow_times.sort_by_key(|(id, _)| std::cmp::Reverse(*id));
    let mut line_times: Vec<(u64, i64)> = by_line
        .iter()
        .map(|(seq, (_, t))| (*seq, unix_ms(*t).saturating_neg()))
        .collect();
    line_times.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
    let by_action: HashMap<u64, &aemu_core::Marker> = actions
        .iter()
        .filter(|m| action_for(&m.what, app))
        .map(|m| (m.id, m))
        .collect();
    let mut action_times: Vec<(u64, i64)> = by_action
        .values()
        .map(|m| (m.id, m.at_ms.saturating_neg()))
        .collect();
    action_times.sort_by_key(|(id, _)| std::cmp::Reverse(*id));
    let mut items = merge_timeline(&flow_times, &line_times, &action_times, MAX_TIMELINE);
    items.reverse();
    items
        .into_iter()
        .filter_map(|item| match item {
            TimelineItem::Flow(id) => {
                let f = by_flow.get(&id)?;
                Some(TimelineRow::Flow {
                    id,
                    time: time_of_day(f.started),
                    method: sanitize_line(&truncate(&f.method, 20), false),
                    path: sanitize_line(&truncate(&f.path, ROW_TEXT), false),
                    status: f.status.map(|s| s.to_string()).unwrap_or_default(),
                })
            }
            TimelineItem::Log(seq) => {
                let (m, t) = by_line.get(&seq)?;
                Some(TimelineRow::Marker {
                    seq,
                    kind: m.kind,
                    time: time_of_day(*t),
                    text: sanitize_line(&truncate(&m.text, ROW_TEXT), false),
                })
            }
            TimelineItem::Marker(id) => {
                let m = by_action.get(&id)?;
                Some(TimelineRow::Action {
                    id,
                    time: time_of_ms(m.at_ms),
                    text: action_text(&m.what),
                })
            }
        })
        .collect()
}

/// What a build was made from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildKey {
    flows: u64,
    /// The Flows filter's generation (a new one rebuilds at once).
    filter: u64,
    logs: Option<(u64, u64)>,
    device: String,
    app: Option<String>,
    clock: Option<DeviceClock>,
    /// The device's actions: how many, and the newest id.
    actions: (usize, Option<u64>),
}

/// The Timeline view.
#[derive(Debug, Default)]
pub struct TimelineView {
    /// The app picked (`None`: the context's, else the first).
    pub picked: Option<String>,
    /// The app context of the tabs, set by the panel each pass.
    pub context: Option<String>,
    /// Logcat runs (set by the panel each pass).
    pub logcat_running: bool,
    /// The device's clock, and whether reading it failed (set by the panel).
    pub clock: Option<DeviceClock>,
    pub clock_failed: bool,
    /// The user's own actions on the device (set by the panel).
    pub actions: Vec<aemu_core::Marker>,
    /// The apps with flows on the device, sorted.
    apps: Vec<String>,
    /// The app shown.
    app: Option<String>,
    rows: Vec<TimelineRow>,
    markers: Vec<LogMarker>,
    logs: Option<(u64, u64)>,
    key: Option<BuildKey>,
    built_at: Option<Instant>,
    selected: Option<usize>,
}

impl TimelineView {
    /// The rows as last built.
    #[cfg(test)]
    pub fn rows(&self) -> &[TimelineRow] {
        &self.rows
    }

    /// Whether a build may happen at `now`.
    fn due(&self, now: Instant) -> bool {
        self.built_at
            .is_none_or(|t| now.saturating_duration_since(t) >= REBUILD_EVERY)
    }

    /// The Logcat buffer is at `version`: its app events are taken (from
    /// `markers`) when they changed and a build may happen.
    pub fn offer_logs(
        &mut self,
        now: Instant,
        version: (u64, u64),
        markers: impl FnOnce() -> Vec<LogMarker>,
    ) {
        if self.logs != Some(version) && self.due(now) {
            self.markers = markers();
            self.logs = Some(version);
        }
    }

    /// Builds the rows again when what they come from changed, at most once
    /// every [`REBUILD_EVERY`]. Returns how long to wait when a change waits.
    /// `filter` is the Flows filter: its generation (a new one is shown at
    /// once, like another app) and which flows it keeps. The app list and
    /// the app events are never filtered.
    pub fn refresh(
        &mut self,
        now: Instant,
        wall: OffsetDateTime,
        device: &str,
        flows: &[FlowSummary],
        flows_version: u64,
        filter: (u64, &dyn Fn(&FlowSummary) -> bool),
    ) -> Option<Duration> {
        let (generation, keep) = filter;
        let key = BuildKey {
            flows: flows_version,
            filter: generation,
            logs: self.logs,
            device: device.to_owned(),
            app: self.picked.clone().or_else(|| self.context.clone()),
            clock: self.clock,
            actions: (self.actions.len(), self.actions.last().map(|m| m.id)),
        };
        if self.key.as_ref() == Some(&key) {
            return None;
        }
        // Another app picked is shown at once; new data waits its turn.
        let same_view = self
            .key
            .as_ref()
            .is_some_and(|k| k.app == key.app && k.filter == key.filter);
        if same_view && !self.due(now) {
            let since = self
                .built_at
                .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
            return Some(REBUILD_EVERY.saturating_sub(since));
        }
        self.apps = apps_of(flows, device);
        // The app picked, else the context's, else the first one with flows.
        let known = |name: &Option<String>| {
            name.as_ref()
                .filter(|n| self.apps.iter().any(|a| a == *n))
                .cloned()
        };
        let app = known(&self.picked)
            .or_else(|| known(&self.context))
            .or_else(|| self.apps.first().cloned());
        self.rows = match &app {
            Some(app) => build_rows_where(
                flows,
                keep,
                device,
                app,
                &self.markers,
                &self.actions,
                self.clock,
                wall,
            ),
            None => vec![],
        };
        if app != self.app {
            self.selected = None;
        }
        self.app = app;
        self.key = Some(key);
        self.built_at = Some(now);
        None
    }

    /// Draws the view; what it asks for.
    pub fn ui(&mut self, ui: &mut Ui) -> Option<TimelineAction> {
        let mut action = None;
        let p = crate::theme::palette_of(ui);
        ui.horizontal_wrapped(|ui| {
            ui.label("App");
            let shown = self.app.as_deref().unwrap_or("None yet");
            egui::ComboBox::from_id_salt("timeline-app")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    for app in &self.apps {
                        if ui
                            .selectable_label(self.app.as_deref() == Some(app), app)
                            .clicked()
                        {
                            self.picked = Some(app.clone());
                        }
                    }
                });
        });
        if !self.logcat_running {
            ui.horizontal_wrapped(|ui| {
                muted(ui, START_LOGCAT_LINE);
                if ui.button(START_LOGCAT).clicked() {
                    action = Some(TimelineAction::StartLogcat);
                }
            });
        } else if self.clock.is_none() {
            ui.horizontal_wrapped(|ui| {
                if self.clock_failed {
                    muted(
                        ui,
                        "Couldn't read the device's clock, so app events aren't shown",
                    );
                    if ui.button("Try again").clicked() {
                        action = Some(TimelineAction::ReadClock);
                    }
                } else {
                    muted(ui, "Reading the device's clock to place app events…");
                }
            });
        }
        if self.app.is_none() {
            muted(
                ui,
                "No app traffic on this device yet. The timeline shows one app's requests \
                 with its process starts and ends, crashes and ANRs from Logcat.",
            );
            return action;
        }
        if self.rows.is_empty() {
            muted(ui, "Nothing for this app yet");
            return action;
        }
        let count = if self.rows.len() >= MAX_TIMELINE {
            format!("The newest {MAX_TIMELINE} items")
        } else if self.rows.len() == 1 {
            "1 item".to_owned()
        } else {
            format!("{} items", self.rows.len())
        };
        muted(ui, count);
        super::list_background(ui, ui.available_height());
        let row_height = ui.spacing().interact_size.y;
        let mut clicked = None;
        let (rows, selected) = (&self.rows, self.selected);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(ui, row_height, rows.len(), |ui, range| {
                for i in range {
                    let Some(row) = rows.get(i) else {
                        continue;
                    };
                    let hit = list_row(ui, ("timeline", i), selected == Some(i), false, |ui| {
                        draw_row(ui, row, &p);
                    });
                    if hit.clicked {
                        clicked = Some(i);
                    }
                }
            });
        if let Some(i) = clicked {
            self.selected = Some(i);
            action = match self.rows.get(i) {
                Some(TimelineRow::Flow { id, .. }) => Some(TimelineAction::ShowFlow(*id)),
                Some(TimelineRow::Marker { seq, .. }) => Some(TimelineAction::ShowLine(*seq)),
                Some(TimelineRow::Action { .. }) | None => action,
            };
        }
        action
    }
}

/// One timeline row: time · method · path · status, or time · the event's
/// word (in its colour) · its text.
fn draw_row(ui: &mut Ui, row: &TimelineRow, p: &crate::theme::Palette) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        match row {
            TimelineRow::Flow {
                time,
                method,
                path,
                status,
                ..
            } => {
                ui.label(RichText::new(time.as_str()).monospace().color(p.muted));
                ui.label(RichText::new(method.as_str()).monospace().strong());
                // The status keeps its place at the end; the path gives way.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !status.is_empty() {
                        ui.label(RichText::new(status.as_str()).monospace());
                    }
                    ui.add(Label::new(RichText::new(path.as_str()).monospace()).truncate());
                });
            }
            TimelineRow::Marker {
                kind, time, text, ..
            } => {
                ui.label(RichText::new(time.as_str()).monospace().color(p.muted));
                ui.label(
                    RichText::new(kind.word())
                        .small()
                        .strong()
                        .color(p.on_accent)
                        .background_color(kind.color(p)),
                );
                ui.add(Label::new(RichText::new(text.as_str()).color(p.muted)).truncate());
            }
            TimelineRow::Action { time, text, .. } => {
                ui.label(RichText::new(time.as_str()).monospace().color(p.muted));
                ui.label(
                    RichText::new(ACTION_WORD)
                        .small()
                        .strong()
                        .color(p.on_accent)
                        .background_color(p.accent),
                );
                ui.add(Label::new(RichText::new(text.as_str())).truncate());
            }
        }
    });
}

#[cfg(test)]
pub(crate) mod testing {
    //! Flows for the timeline tests.

    use aemu_core::{EditMark, FlowId, FlowState, FlowSummary, OffsetDateTime, Origin, Transport};

    /// A GET of `package` on device `d`, `secs` after 1 800 000 000.
    pub fn flow(id: u64, secs: i64, package: Option<&str>) -> FlowSummary {
        FlowSummary {
            id: FlowId(id),
            seq: id,
            conn: 1,
            started: OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).expect("time"),
            device: "d".into(),
            package: package.map(str::to_owned),
            method: "GET".into(),
            scheme: "https".into(),
            host: "api.test".into(),
            path: format!("/item/{id}"),
            status: Some(200),
            content_type: None,
            req_size: 0,
            res_size: 0,
            duration_ms: Some(5),
            state: FlowState::Complete,
            transport: Transport::Tcp,
            protocol: None,
            origin: Origin::Device,
            req_edit: EditMark::default(),
            res_edit: EditMark::default(),
            app_source: aemu_core::AppSource::Inferred,
            ws_messages: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::flow;
    use super::*;
    use crate::panels::table;
    use crate::panels::traffic::{TrafficMode, TrafficView};
    use aemu_core::{Command, DeviceKind, FlowStore, NewFlow, Protocol, StoreLimits, Transport};
    use std::sync::Arc;

    fn clock(offset_secs: i32, skew_secs: i64) -> DeviceClock {
        DeviceClock {
            offset_secs,
            skew_secs,
        }
    }

    fn at(unix: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(unix).expect("time")
    }

    /// A minute ago (the same in every call of a test run): the view places
    /// log lines in the year around now.
    fn base() -> i64 {
        static BASE: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
        *BASE.get_or_init(|| OffsetDateTime::now_utc().unix_timestamp() - 60)
    }

    #[test]
    fn december_line_read_in_january_is_last_year() {
        let c = clock(0, 0);
        // 2027-01-01 00:30 UTC.
        let now = at(1_798_763_400);
        let ms = parse_log_time_ms("12-31 23:59:00.000").expect("time");
        let t = host_time_of_log(ms, now, c).expect("a time");
        assert_eq!(t.unix_timestamp(), 1_798_761_540, "2026-12-31 23:59 UTC");
        // A January line read in January stays in this year.
        let ms = parse_log_time_ms("01-01 00:10:00.000").expect("time");
        let t = host_time_of_log(ms, now, c).expect("a time");
        assert_eq!(t.unix_timestamp(), 1_798_762_200);
        // A device a little ahead is still this year.
        let ms = parse_log_time_ms("01-01 00:31:00.000").expect("time");
        let t = host_time_of_log(ms, now, c).expect("a time");
        assert_eq!(t.unix_timestamp(), 1_798_763_460);
        // February 29 in no leap year near: nothing.
        let ms = parse_log_time_ms("02-29 10:00:00.000").expect("time");
        assert_eq!(host_time_of_log(ms, now, c), None);
    }

    fn begin(s: &FlowStore, conn: u64, secs: i64, path: &str) -> FlowId {
        s.begin(
            NewFlow {
                started: at(base() + secs),
                device: "d".into(),
                conn,
                method: "GET".into(),
                scheme: "https".into(),
                host: "api.test".into(),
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
        a: [FlowId; 2],
    }

    /// Two flows of `com.a` (at +0 s and +20 s) and one of `com.b` (+3 s).
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(FlowStore::new(
            dir.path().join("spill"),
            StoreLimits::default(),
        ));
        let a0 = begin(&store, 1, 0, "/first");
        begin(&store, 2, 3, "/other");
        let a1 = begin(&store, 3, 20, "/second");
        store.set_package_for_conn("d", 1, "com.a".into());
        store.set_package_for_conn("d", 3, "com.a".into());
        store.set_package_for_conn("d", 2, "com.b".into());
        Fixture {
            _dir: dir,
            store,
            a: [a0, a1],
        }
    }

    const CLOCK: DeviceClock = DeviceClock {
        offset_secs: 3600,
        skew_secs: 5,
    };

    /// An event of `app` at +`secs` s (host time), as the device logs it.
    fn marker(seq: u64, kind: MarkerKind, app: &str, secs: i64) -> LogMarker {
        LogMarker {
            seq,
            kind,
            app: app.into(),
            time: log_time_of(at(base() + secs), CLOCK),
            text: format!("{app} event"),
        }
    }

    fn markers() -> Vec<LogMarker> {
        vec![
            marker(10, MarkerKind::Started, "com.a", 5),
            marker(11, MarkerKind::Started, "com.b", 7),
            marker(12, MarkerKind::Crash, "com.a", 10),
            marker(13, MarkerKind::Anr, "com.a", 30),
        ]
    }

    fn tab(f: &Fixture, running: bool) -> TrafficView {
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&f.store), 1);
        v.pull(&f.store, 1);
        v.set_mode(TrafficMode::Timeline);
        v.timeline.clock = Some(CLOCK);
        v.timeline.logcat_running = running;
        v.timeline.picked = Some("com.a".into());
        v.timeline.offer_logs(Instant::now(), (10, 14), markers);
        v
    }

    fn pass(
        ctx: &egui::Context,
        v: &mut TrafficView,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let mut pick = None;
        let input = table::testing::input((1000.0, 800.0), events);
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
        (out, texts)
    }

    fn texts_of(ctx: &egui::Context, v: &mut TrafficView) -> Vec<(String, egui::Rect)> {
        pass(ctx, v, vec![]);
        pass(ctx, v, vec![]).1
    }

    fn click(ctx: &egui::Context, v: &mut TrafficView, label: &str) -> Vec<Command> {
        let texts = texts_of(ctx, v);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let mut out = pass(ctx, v, down).0;
        out.extend(pass(ctx, v, up).0);
        out
    }

    fn kinds(rows: &[TimelineRow]) -> Vec<String> {
        rows.iter()
            .map(|r| match r {
                TimelineRow::Flow { path, .. } => path.clone(),
                TimelineRow::Marker { kind, .. } => kind.word().to_owned(),
                TimelineRow::Action { text, .. } => text.clone(),
            })
            .collect()
    }

    fn action(id: u64, at_ms: i64, what: aemu_core::MarkerKind) -> aemu_core::Marker {
        aemu_core::Marker { id, at_ms, what }
    }

    #[test]
    fn timeline_shows_markers_with_24_hour_times() {
        use aemu_core::MarkerKind as K;
        let local_hour = |ms: i64| {
            let t = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).unwrap();
            time_of_day(t)[..2].parse::<u8>().unwrap()
        };
        // A moment whose local hour is past noon, wherever the tests run.
        let base_ms = 1_800_000_000_000_i64;
        let pm_ms = (0..24)
            .map(|h| base_ms + h * 3_600_000)
            .find(|ms| local_hour(*ms) >= 13)
            .unwrap();
        let flows = [flow(1, pm_ms / 1000 - 1_800_000_000 + 1, Some("com.a"))];
        let actions = [
            action(1, pm_ms, K::DozeOn),
            action(2, pm_ms + 2_000, K::StandbyOn("com.b".into())),
            action(3, pm_ms + 3_000, K::StandbyOff("com.a".into())),
            action(4, pm_ms + 4_000, K::RouteStarted),
        ];
        let rows = build_rows_where(
            &flows,
            &|_| true,
            "d",
            "com.a",
            &[],
            &actions,
            None,
            at(1_800_000_100),
        );
        // In time order with the flow; another app's Standby left out.
        assert_eq!(
            kinds(&rows),
            [
                "Entered Doze",
                "/item/1",
                "Made com.a active",
                "Route started"
            ]
        );
        let TimelineRow::Action { time, .. } = &rows[0] else {
            panic!("an action first: {rows:?}");
        };
        let t = OffsetDateTime::from_unix_timestamp_nanos(i128::from(pm_ms) * 1_000_000).unwrap();
        let local = query_time(t);
        assert!(local.ends_with(time.as_str()), "{local} {time}");
        // 24-hour: the hour is 13 or later, and there's no AM or PM.
        assert!(time[..2].parse::<u8>().unwrap() >= 13, "{time}");
        assert_eq!(time.len(), "HH:MM:SS.mmm".len(), "{time}");
        assert!(!time.contains("AM") && !time.contains("PM"));
        // Drawn with their word and time.
        let mut view = TimelineView {
            actions: actions.to_vec(),
            ..TimelineView::default()
        };
        view.refresh(
            Instant::now(),
            at(1_800_000_100),
            "d",
            &flows,
            1,
            (0, &|_| true),
        );
        assert_eq!(view.rows().len(), 4);
        let ctx = egui::Context::default();
        let texts = crate::workspaces::testing::texts(&ctx, |ui| {
            view.ui(ui);
        });
        assert!(texts.iter().any(|t| t == ACTION_WORD), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Entered Doze"), "{texts:?}");
        assert!(texts.iter().any(|t| t == time), "{texts:?}");
    }

    #[test]
    fn timeline_interleaves_flows_and_markers() {
        let f = fixture();
        let mut v = tab(&f, true);
        let ctx = egui::Context::default();
        let texts: Vec<String> = texts_of(&ctx, &mut v).into_iter().map(|t| t.0).collect();
        assert_eq!(
            kinds(v.timeline.rows()),
            ["/first", "Process started", "Crash", "/second", "ANR"],
            "com.b left out"
        );
        for word in ["Process started", "Crash", "ANR", "/first", "GET"] {
            assert!(texts.iter().any(|t| t == word), "{word} in {texts:?}");
        }
        assert!(!texts.iter().any(|t| t.contains(START_LOGCAT_LINE)));
        // The flow's time is this computer's, as the Time column shows it.
        let TimelineRow::Flow { time, .. } = &v.timeline.rows()[0] else {
            panic!("a flow first");
        };
        let local = query_time(at(base()));
        assert!(local.ends_with(time.as_str()), "{local} {time}");
        // Without the clock the events can't be placed: flows only.
        let rows = build_rows(
            &[flow(1, 0, Some("com.a")), flow(2, 1, Some("com.b"))],
            "d",
            "com.a",
            &markers(),
            None,
            at(1_800_000_100),
        );
        assert_eq!(kinds(&rows), ["/item/1"]);
        assert!(
            matches!(&rows[0], TimelineRow::Flow { method, status, .. } if method == "GET" && status == "200")
        );
        // Capped at the newest MAX_TIMELINE.
        let many: Vec<FlowSummary> = (0..MAX_TIMELINE as u64 + 10)
            .map(|i| flow(i, i as i64, Some("com.a")))
            .collect();
        let rows = build_rows(&many, "d", "com.a", &[], None, at(1_800_000_000));
        assert_eq!(rows.len(), MAX_TIMELINE);
        assert!(
            matches!(rows.last(), Some(TimelineRow::Flow { id, .. }) if id.0 == MAX_TIMELINE as u64 + 9)
        );
    }

    #[test]
    fn timeline_rebuilds_at_most_once_a_second() {
        let f = fixture();
        let mut v = tab(&f, true);
        let t0 = Instant::now();
        let wall = at(1_800_000_100);
        let rows = v.timeline.refresh(t0, wall, "d", &[], 1, (0, &|_| true));
        assert_eq!(rows, None);
        let flows = [flow(1, 0, Some("com.a"))];
        let wait = v.timeline.refresh(t0, wall, "d", &flows, 2, (0, &|_| true));
        assert!(wait.is_some(), "waits for the next second");
        assert!(
            v.timeline
                .rows()
                .iter()
                .all(|r| !matches!(r, TimelineRow::Flow { .. }))
        );
        let later = t0 + REBUILD_EVERY;
        assert_eq!(
            v.timeline
                .refresh(later, wall, "d", &flows, 2, (0, &|_| true)),
            None
        );
        assert!(kinds(v.timeline.rows()).contains(&"/item/1".to_owned()));
    }

    #[test]
    fn timeline_follows_the_filter() {
        let f = fixture();
        let mut v = tab(&f, true);
        let ctx = egui::Context::default();
        texts_of(&ctx, &mut v);
        assert_eq!(
            kinds(v.timeline.rows()),
            ["/first", "Process started", "Crash", "/second", "ANR"]
        );
        // At once; the app's Logcat events stay.
        v.set_query("-path:/first");
        texts_of(&ctx, &mut v);
        assert_eq!(
            kinds(v.timeline.rows()),
            ["Process started", "Crash", "/second", "ANR"]
        );
        // No flow matches: the app is still offered, its events still show.
        v.set_query("host:nothing.test");
        texts_of(&ctx, &mut v);
        assert_eq!(
            kinds(v.timeline.rows()),
            ["Process started", "Crash", "ANR"]
        );
        v.set_query("");
        texts_of(&ctx, &mut v);
        assert_eq!(
            kinds(v.timeline.rows()),
            ["/first", "Process started", "Crash", "/second", "ANR"]
        );
    }

    #[test]
    fn timeline_asks_for_logcat_when_off() {
        let f = fixture();
        let mut v = tab(&f, false);
        let ctx = egui::Context::default();
        let texts: Vec<String> = texts_of(&ctx, &mut v).into_iter().map(|t| t.0).collect();
        assert!(texts.iter().any(|t| t == START_LOGCAT_LINE), "{texts:?}");
        click(&ctx, &mut v, START_LOGCAT);
        assert_eq!(v.take_timeline_request(), Some(TimelineAction::StartLogcat));
    }

    #[test]
    fn timeline_click_jumps() {
        let f = fixture();
        let mut v = tab(&f, true);
        let ctx = egui::Context::default();
        click(&ctx, &mut v, "/second");
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert_eq!(
            v.selected_ids().iter().copied().collect::<Vec<_>>(),
            vec![f.a[1]]
        );
        v.set_mode(TrafficMode::Timeline);
        click(&ctx, &mut v, "Crash");
        assert_eq!(
            v.take_timeline_request(),
            Some(TimelineAction::ShowLine(12))
        );
        assert_eq!(v.mode(), TrafficMode::Timeline);
    }

    #[test]
    fn filter_app_takes_only_package_names() {
        assert_eq!(filter_app("com.a"), Some("com.a"));
        assert_eq!(filter_app("com.a:remote"), Some("com.a"));
        assert_eq!(filter_app("unknown"), None);
        assert_eq!(filter_app("com.a b"), None);
        assert_eq!(filter_app("com.a\"x"), None);
        assert_eq!(filter_app(""), None);
    }
}
