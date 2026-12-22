//! The Traffic tab: this device's proxy switch with its port, the QUIC
//! switch, the filter and the table of recorded flows (pulled from the
//! core's flow store as they change), the inspector of the focused flow,
//! the exports (Copy as cURL, HAR, sessions), and the Certificate, Raw
//! capture and Match & Replace sections.
//!
//! Every flow field came from device or network traffic and is untrusted:
//! it is cut, made plain by `sanitize_line` and drawn as a plain label only.

use super::capture::CaptureView;
use super::certs::{CertSection, DeviceFacts};
use super::compare::{CompareAction, CompareSource, CompareView};
use super::endpoints::{EndpointsAction, EndpointsView};
use super::finding_explain;
use super::findings::{FindingsAction, FindingsView};
use super::inspector::{
    CRED_FOUND, CRED_UNCHECKED, CredAction, CredChoice, CredDialog, GONE, InspectTab, Inspector,
    QUIC_LABEL, SEND_TO_REPEATER, is_http_request,
};
use super::intercept::InterceptView;
use super::listnav::ListNav;
use super::marks::{MarkCache, marked_text, shifted};
use super::repeater::RepeaterView;
use super::rules::{self, RulesSection};
use super::table::{self, Col, Spec, mono};
use super::timeline::{TimelineAction, TimelineView};
use super::tlsreject::{TlsAction, TlsContext, TlsRejectView};
use super::traffic_filters::{self as filt, End, Unit};
use super::{focus_ring, list_background};
use crate::model::{Availability, format_bytes};
use crate::pickers::Pick;
use crate::widgets::{self, MessageKind, muted, truncate};
use aemu_core::{
    AppSource, BodyForm, CREDENTIALS_LEFT_OUT, Command, CredentialCheck, CredentialMode,
    DECODE_FAILED, DeviceKind, ENDPOINTS_SAVE_FAILED, Event, FINDINGS_SAVE_FAILED, FindingTag,
    FindingsSnapshot, FlowFacts, FlowId, FlowKind, FlowPart, FlowQuery, FlowState, FlowStore,
    FlowSummary, HAR_EXPORT_FAILED, HarCredentials, HeldId, HeldView, Highlighter, HostIsolation,
    InterceptCommand, InterceptSettings, MAX_CURL_BODY, MAX_QUERY_CHARS, MatchReplaceSettings,
    Origin, ProxyCommand, QUIC_NEEDS_ROOT, QueryError, SAVED_ENDPOINTS, SAVED_FINDINGS, SAVED_HAR,
    SAVED_HAR_LEFT_OUT, SAVED_SESSION, SESSION_OPEN_FAILED, SESSION_SAVE_FAILED, SearchSnapshot,
    Side, SortKey, TrafficPrefs, Transport, UserError, flow_kind, flow_token,
    flows_credential_check, has_secret, is_websocket, query_tokens, sanitize_line, sort_flows,
    tls_rejected_label, to_curl_checked,
};
use egui::{Button, Id, Label, Modifiers, RichText, TextEdit, Ui, vec2};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;

/// Under the switches on a Play Store device (the App column is always
/// `unknown` there).
pub const APP_NAMES_PLAY: &str = "App names need root (Research devices)";
/// Beside the App picker when it is off: short, the section's note says
/// the rest.
pub const APP_PICKER_OFF: &str = "Needs root";
/// Under the switches on a Research device.
pub const APP_NAMES_GUESS: &str = "App names are a best guess from the device's connection table, marked (inferred); an app whose web traffic is sent through the proxy (its detail view in Apps) is named for certain";
/// Clear while a saved session is shown.
pub const SESSION_NO_CLEAR: &str = "This is a saved session; close it to clear live traffic";
/// Clear with nothing recorded.
pub const NOTHING_TO_CLEAR: &str = "No traffic recorded";
/// The proxy switch of a device that isn't running.
pub const NOT_RUNNING: &str = "Start the device to use the proxy";
/// The flow row menu entry that opens Logcat around a request.
pub const LOGCAT_AROUND: &str = "Show Logcat around this";
/// The row menu entry that compares the two flows chosen.
pub const COMPARE: &str = "Compare";
/// The proxy switch while a switch is under way.
pub const PROXY_WAIT: &str = "Switching the proxy…";
/// The QUIC switch while the proxy is off.
pub const QUIC_PROXY_OFF: &str = "Turn the proxy on first";
/// Export HAR… with no flow shown.
/// The Remove HSTS switch, its hover text and the line while it is on.
pub const REMOVE_HSTS_LABEL: &str = "Remove HSTS";
pub const REMOVE_HSTS_HOVER: &str = "Deletes the Strict-Transport-Security header from responses, so sites can't newly mark themselves HTTPS-only in the device's apps. Responses it changed are marked as edited.";
pub const REMOVING_HSTS: &str = "Removing HSTS";
pub const NOTHING_TO_EXPORT: &str = "No flows to export";
/// Save session… with nothing recorded.
pub const NOTHING_TO_SAVE: &str = "No traffic to save";
/// An export control while another export is under way.
pub const EXPORT_BUSY: &str = "Wait for the export under way";
/// The app filter with no app chosen.
pub const ALL_APPS: &str = "All apps";
/// The most apps the app filter lists.
pub const MAX_APPS: usize = 200;
/// What the inspector says with no row chosen.
pub const SELECT_A_REQUEST: &str = "Select a request to see it here";
/// The share of the room the table takes at least and at most (the
/// inspector has the rest).
pub const MIN_SPLIT: f32 = 0.15;
pub const MAX_SPLIT: f32 = 0.85;
/// What the filter field says when it is empty.
pub const QUERY_HINT: &str = "host:api.example.com -method:GET status:4xx is:error";
/// The searching line before the core's first answer.
pub const SEARCH_STARTING: &str = "Searching bodies and headers…";
/// The keys whose answer needs the core's body search.
const CONTENT_KEYS: [&str; 4] = ["body", "header", "req", "res"];
/// Characters of a bad token shown in the hint under the field.
const TOKEN_SHOWN: usize = 30;
/// Characters of a cell drawn (a URL may be 16 KiB).
const CELL_CHARS: usize = 300;
/// Characters of a cell's hover text.
const HOVER_CHARS: usize = 2000;
/// Rows taken from the store per pass (the store hands out at most 2000 at
/// a time); the rest come in the next passes.
const PULLS_PER_PASS: usize = 30;
/// Rows per pull.
const PULL_ROWS: usize = 2000;

/// What the core last said about this device's proxy (`Event::ProxyState`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyStatus {
    pub on: bool,
    pub port: Option<u16>,
    /// `None`: no QUIC block possible (Play Store device, or proxy off).
    pub quic_blocked: Option<bool>,
    /// What failed, as plain text.
    pub error: Option<String>,
}

impl ProxyStatus {
    /// The status an `Event::ProxyState` carries (`None` for other events,
    /// and for an export's or decode's error: that belongs to its control,
    /// and is no answer of the proxy switch).
    pub fn of_event(event: &Event) -> Option<(&str, ProxyStatus)> {
        let Event::ProxyState {
            device,
            on,
            port,
            quic_blocked,
            error,
        } = event
        else {
            return None;
        };
        if error.as_ref().is_some_and(is_action_error) {
            return None;
        }
        let error = error.as_ref().map(|e| {
            let text = if e.next_step.is_empty() {
                e.title.clone()
            } else {
                format!("{} {}", e.title, e.next_step)
            };
            sanitize_line(&truncate(&text, 500), false)
        });
        Some((
            device.as_str(),
            ProxyStatus {
                on: *on,
                port: *port,
                quic_blocked: *quic_blocked,
                error,
            },
        ))
    }
}

/// Whether `raw` (one token as typed) is a plain `package:` token.
fn is_package_token(raw: &str) -> bool {
    raw.get(..8)
        .is_some_and(|k| k.eq_ignore_ascii_case("package:"))
}

/// The app a plain `package:` token of the query names (quotes taken off;
/// `=<name>` is the exact form the app picker writes).
pub fn package_in_query(text: &str) -> Option<String> {
    aemu_core::query_tokens(text)
        .iter()
        .filter(|t| is_package_token(t))
        .map(|t| t[8..].replace('"', ""))
        .find(|v| !v.is_empty())
}

/// The query with its plain `package:` tokens replaced by one for the
/// whole name `package` (`package:=<name>`, quoted when it holds spaces),
/// or removed for `None`; the other tokens are kept as typed.
pub fn set_package_query(text: &str, package: Option<&str>) -> String {
    let mut parts: Vec<String> = aemu_core::query_tokens(text)
        .into_iter()
        .filter(|t| !is_package_token(t))
        .collect();
    if let Some(p) = package {
        let p = p.replace('"', "");
        if p.is_empty() || p.chars().any(char::is_whitespace) {
            parts.push(format!("package:\"={p}\""));
        } else {
            parts.push(format!("package:={p}"));
        }
    }
    parts.join(" ")
}

/// The app filter's entries: All apps, unknown, then `apps`; every app is
/// marked inferred.
pub fn app_labels(apps: &[String]) -> Vec<String> {
    let mut out = vec![ALL_APPS.to_string(), "unknown (inferred)".to_string()];
    out.extend(apps.iter().map(|a| format!("{a} (inferred)")));
    out
}

/// Whether the app filter can be used (app names need root).
pub fn app_filter_availability(kind: DeviceKind) -> Availability {
    match kind {
        DeviceKind::PlayStore => Err(APP_PICKER_OFF),
        DeviceKind::Research => Ok(()),
    }
}

/// The traffic filter's help, made from the parser's keys.
pub fn traffic_help_text() -> String {
    super::logquery_bar::query_help_text(&aemu_core::flow_query_help())
}

/// Whether `e` is the error of an export or a decode (shown where that
/// action was started).
fn is_action_error(e: &UserError) -> bool {
    e.title == HAR_EXPORT_FAILED || e.title == DECODE_FAILED
}

/// An error as one plain line: title, details, next step.
pub(super) fn error_line(e: &UserError) -> String {
    let mut text = e.title.clone();
    if !e.details.is_empty() {
        text.push_str(": ");
        text.push_str(&e.details.replace('\n', " "));
    }
    if !e.next_step.is_empty() {
        text.push(' ');
        text.push_str(&e.next_step);
    }
    sanitize_line(&truncate(&text, 600), false)
}

/// Where an export or session was saved, as one plain line.
fn saved_line(what: &str, path: &std::path::Path) -> String {
    sanitize_line(&truncate(&super::saved_text(what, path), 600), false)
}

/// The names the settings keep the columns under, in [`columns`] order.
pub const COLUMN_NAMES: [&str; 15] = [
    "time", "device", "app", "method", "host", "findings", "edited", "path", "status", "kind",
    "type", "proto", "req", "res", "duration",
];

/// The columns of the builds that saved the columns that are on (a list
/// without a hidden entry): a column added since shows by default.
const LEGACY_COLUMNS: [&str; 13] = [
    "time", "device", "app", "method", "host", "path", "status", "kind", "type", "proto", "req",
    "res", "duration",
];

/// A hidden column is saved as this prefix and its name (`nokind`): the
/// settings keep plain `a-z` names, and a column added later, being in no
/// saved list, shows by default.
const HIDDEN_PREFIX: &str = "no";

/// The Findings column (in [`columns`] order).
pub const FINDINGS_COL: usize = 5;
/// The Edited column.
pub const EDITED_COL: usize = 6;
/// The Path column.
pub const PATH_COL: usize = 7;
/// The Host column.
pub const HOST_COL: usize = 4;

/// Where "Auto scroll" finds the newest flow, by the sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FollowEnd {
    /// Time ascending: the newest is the last row.
    Bottom,
    /// Time descending: the newest is the first row.
    Top,
    /// Another sort: the newest is where the sort puts it.
    InPlace,
}

/// The Flows tab's Auto scroll switch and its hover.
pub const AUTO_SCROLL: &str = "Auto scroll";
pub const AUTO_SCROLL_HOVER: &str = "Scroll to the newest flow as flows arrive";

/// The Edited column's title hover.
pub const EDITED_COL_HOVER: &str = "Changed in Intercept: a filled pencil when you edited a side by hand, an outlined one when only a rule changed it (Match & Replace, or Remove HSTS). Hover the pencil to see which side; the inspector highlights each change.";

/// The Findings column's title hover.
pub const FINDINGS_COL_HOVER: &str = "Findings: ⚑ a finding of Low severity or above, ○ Info findings only. Hover the mark to see why; the inspector's Overview lists them too.";

/// The traffic table's columns, in [`SORT_KEYS`] order. The highest
/// priority number goes first when the panel is narrow: Device, Proto,
/// Type, Req and Res before the rest. The user picks which are on.
pub fn columns() -> [Col<'static>; 15] {
    [
        Col::new("Time", 92.0)
            .priority(3)
            .hover("When the request started (local time)"),
        Col::new("Device", 100.0).priority(9),
        Col::new("App", 140.0).priority(2).hover(
            "The app that opened the connection: (inferred) marks a best guess, never certain; \
             a name without it came through the app's redirect, which is certain",
        ),
        Col::new("Method", 64.0).priority(1),
        Col::new("Host", 160.0).priority(1),
        Col::new("⚑", 28.0).priority(1).hover(FINDINGS_COL_HOVER),
        Col::new("✎", 28.0).priority(1).hover(EDITED_COL_HOVER),
        Col::fill("Path"),
        Col::new("Status", 70.0).priority(1),
        Col::new("Kind", 64.0)
            .priority(4)
            .hover("The kind of file: from the content type, else the path's extension"),
        Col::new("Type", 120.0)
            .priority(7)
            .hover("The response's content type"),
        Col::new("Proto", 70.0)
            .priority(8)
            .hover("HTTP/1.1 or h2 (HTTP/2)"),
        Col::new("Req", 70.0)
            .numeric()
            .priority(6)
            .hover("Request body size"),
        Col::new("Res", 70.0)
            .numeric()
            .priority(5)
            .hover("Response body size"),
        Col::new("Duration", 76.0).numeric().priority(4),
    ]
}

/// The sort key of each column (`None`: the column doesn't sort).
pub const SORT_KEYS: [Option<SortKey>; 15] = [
    Some(SortKey::Time),
    Some(SortKey::Device),
    Some(SortKey::Package),
    Some(SortKey::Method),
    Some(SortKey::Host),
    Some(SortKey::Findings),
    Some(SortKey::Edited),
    Some(SortKey::Path),
    Some(SortKey::Status),
    None,
    Some(SortKey::Type),
    None,
    Some(SortKey::ReqSize),
    Some(SortKey::ResSize),
    Some(SortKey::Duration),
];

/// The line under the switches about the App column (always shown, never
/// only on hover).
pub fn app_names_note(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::PlayStore => APP_NAMES_PLAY,
        DeviceKind::Research => APP_NAMES_GUESS,
    }
}

/// Whether the proxy switch can be used.
pub fn proxy_availability(running: bool, pending: bool) -> Availability {
    if !running {
        Err(NOT_RUNNING)
    } else if pending {
        Err(PROXY_WAIT)
    } else {
        Ok(())
    }
}

/// The proxy switch's hover text: on a Research device turning it on also
/// installs the certificate.
pub fn proxy_switch_hover(on: bool, kind: DeviceKind) -> String {
    if on {
        "Take this device off the proxy".to_owned()
    } else if kind == DeviceKind::Research {
        format!(
            "Send this device's HTTP and HTTPS traffic through the app's proxy. {}",
            crate::toolbar::PROXY_TRUSTS
        )
    } else {
        "Send this device's HTTP and HTTPS traffic through the app's proxy".to_owned()
    }
}

/// Whether the QUIC switch can be used.
pub fn quic_availability(
    kind: DeviceKind,
    running: bool,
    proxy_on: bool,
    pending: bool,
) -> Availability {
    if !running {
        Err(NOT_RUNNING)
    } else if kind == DeviceKind::PlayStore {
        Err(QUIC_NEEDS_ROOT)
    } else if pending {
        // Its answer would end the pending switch early.
        Err(PROXY_WAIT)
    } else if !proxy_on {
        Err(QUIC_PROXY_OFF)
    } else {
        Ok(())
    }
}

/// Whether the Remove HSTS switch can be used: only while the device's
/// proxy is on (and no proxy switch is under way).
pub fn hsts_availability(running: bool, proxy_on: bool, pending: bool) -> Availability {
    if !running {
        Err(NOT_RUNNING)
    } else if pending {
        Err(PROXY_WAIT)
    } else if !proxy_on {
        Err(QUIC_PROXY_OFF)
    } else {
        Ok(())
    }
}

/// Whether Clear can be used: never on a saved session (the live store is
/// hidden behind it).
pub fn clear_availability(read_only: bool, empty: bool) -> Availability {
    if read_only {
        Err(SESSION_NO_CLEAR)
    } else if empty {
        Err(NOTHING_TO_CLEAR)
    } else {
        Ok(())
    }
}

/// The command that switches device `id`'s proxy on (or off).
pub fn proxy_command(id: &str, on: bool) -> Command {
    let id = id.to_string();
    Command::Proxy(if on {
        ProxyCommand::Enable(id)
    } else {
        ProxyCommand::Disable(id)
    })
}

/// The Status column of a flow (a failed one's with its reason); a
/// TLS-rejected flow's label is chosen from the device's current
/// certificate status.
pub fn status_text(s: &FlowSummary, api: u32, system_trusted: bool) -> String {
    match (&s.state, s.status) {
        (FlowState::TlsRejected, _) => tls_rejected_label(api, system_trusted).to_string(),
        // The reason shows in the cell (cut to fit), not only on hover.
        (FlowState::Error(e), _) => format!("Error: {}", sanitize_line(&truncate(e, 80), false)),
        (_, Some(code)) => code.to_string(),
        (FlowState::Pending, None) => "…".to_string(),
        (FlowState::Complete, None) => String::new(),
    }
}

/// The muted line about host isolation.
pub fn isolation_line(state: &HostIsolation) -> String {
    match state {
        HostIsolation::Blocked => {
            "Host services blocked: apps on the device can't reach this app's adb server or the emulator's ports".to_string()
        }
        HostIsolation::ListenerOnly(_) => {
            "Host services blocked: apps on the device reach only this device's proxy on this computer".to_string()
        }
        HostIsolation::Unavailable(why) => format!(
            "Host services not blocked: {}",
            sanitize_line(&truncate(why, 300), false)
        ),
    }
}

/// `HH:MM:SS.mmm` in local time.
fn clock(s: &FlowSummary) -> String {
    let unix = s.started.unix_timestamp();
    let local = unix + i64::from(aemu_platform::local_offset_secs(unix));
    let t = local.rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        t / 3600,
        t % 3600 / 60,
        t % 60,
        s.started.millisecond()
    )
}

fn duration(ms: Option<u64>) -> String {
    match ms {
        None => String::new(),
        Some(ms) if ms < 1000 => format!("{ms} ms"),
        Some(ms) => format!("{:.1} s", ms as f64 / 1000.0),
    }
}

/// Untrusted text as a cell shows it.
fn plain(text: &str) -> String {
    sanitize_line(&truncate(text, CELL_CHARS), false)
}

/// The marks at the start of a Path cell (Decision 25): `✎` a side was
/// edited (by rules or by hand), `↻` sent by you (Repeater, Intruder), `⇄`
/// a WebSocket; each followed by a space. Findings have their own column.
pub fn path_marks(s: &FlowSummary) -> String {
    let mut marks = String::new();
    if s.req_edit.is_edited() || s.res_edit.is_edited() {
        marks.push_str("✎ ");
    }
    if s.origin != Origin::Device {
        marks.push_str("↻ ");
    }
    if is_websocket(s) {
        marks.push_str("⇄ ");
    }
    marks
}

/// Who changed a flow, as its Edited cell's pencil says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditTag {
    /// The owner changed a side in Intercept.
    Hand,
    /// Only rules changed it (Match & Replace, or Remove HSTS).
    Rule,
}

impl EditTag {
    /// The tag of flow `s`: by hand wins over rules; `None` unedited.
    pub fn of(s: &FlowSummary) -> Option<EditTag> {
        if s.req_edit.hand || s.res_edit.hand {
            Some(EditTag::Hand)
        } else if s.req_edit.rules || s.res_edit.rules {
            Some(EditTag::Rule)
        } else {
            None
        }
    }
}

/// What the Edited cell's pencil says, side by side: "Request changed in
/// Intercept", "Response changed by a rule (Match & Replace or Remove
/// HSTS)", one line each; `None` unedited.
pub fn edit_hover(s: &FlowSummary) -> Option<String> {
    let lines: Vec<String> = [("Request", s.req_edit), ("Response", s.res_edit)]
        .into_iter()
        .filter_map(|(side, mark)| match (mark.hand, mark.rules) {
            (true, true) => Some(format!("{side} changed in Intercept and by a rule")),
            (true, false) => Some(format!("{side} changed in Intercept")),
            (false, true) => Some(format!(
                "{side} changed by a rule (Match & Replace or Remove HSTS)"
            )),
            (false, false) => None,
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// The pencil of the Edited cell, painted (no font glyph): filled in the
/// accent for an edit by hand, outlined and muted when only rules changed
/// it (the shape differs, not only the colour).
fn edited_cell(ui: &mut Ui, tag: Option<EditTag>, p: &crate::theme::Palette) {
    let Some(tag) = tag else {
        return;
    };
    let (rect, response) = ui.allocate_exact_size(vec2(14.0, 14.0), egui::Sense::hover());
    let name = match tag {
        EditTag::Hand => "Edited in Intercept",
        EditTag::Rule => "Changed by a rule",
    };
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, name));
    let (body, tip) = pencil(rect.center());
    let painter = ui.painter();
    match tag {
        EditTag::Hand => {
            let stroke = egui::Stroke::new(1.0, p.accent);
            painter.add(egui::Shape::convex_polygon(body.to_vec(), p.accent, stroke));
            painter.add(egui::Shape::convex_polygon(tip.to_vec(), p.accent, stroke));
        }
        EditTag::Rule => {
            let stroke = egui::Stroke::new(1.2, p.muted);
            painter.add(egui::Shape::convex_polygon(
                body.to_vec(),
                egui::Color32::TRANSPARENT,
                stroke,
            ));
            painter.add(egui::Shape::convex_polygon(
                tip.to_vec(),
                egui::Color32::TRANSPARENT,
                stroke,
            ));
        }
    }
}

/// A pencil around `c`, pointing down-left: its body (four corners) and its
/// tip (three).
fn pencil(c: egui::Pos2) -> ([egui::Pos2; 4], [egui::Pos2; 3]) {
    let dir = vec2(1.0, -1.0).normalized();
    let n = vec2(1.0, 1.0).normalized() * 2.0;
    let point = c - dir * 6.0;
    let neck = point + dir * 4.0;
    let end = c + dir * 6.0;
    (
        [neck + n, end + n, end - n, neck - n],
        [point, neck - n, neck + n],
    )
}

/// The Findings cell: `⚑` for a finding of Low severity or above, a small
/// muted hollow circle for Info findings only (a shape, not only a
/// colour), else nothing.
fn findings_cell(ui: &mut Ui, mark: FindingMark, p: &crate::theme::Palette) {
    match mark {
        FindingMark::Flagged => {
            ui.add(Label::new("⚑"));
        }
        FindingMark::Info => {
            let (rect, _) = ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
            ui.painter()
                .circle_stroke(rect.center(), 3.0, egui::Stroke::new(1.2, p.muted));
        }
        FindingMark::None => {}
    }
}

/// How wide a findings tip may grow before it wraps.
const TIP_WIDTH: f32 = 420.0;

/// The Findings cell's tip: each finding of the flow explained (at most
/// [`finding_explain::MAX_EXPLAINED`], then "… N more"), titles in
/// `strong`. Shown while the pointer is on the mark, gone when it leaves.
pub fn findings_tip(
    list: &[aemu_core::Finding],
    font: egui::FontId,
    strong: egui::Color32,
    text: egui::Color32,
) -> egui::text::LayoutJob {
    let (shown, more) = finding_explain::explain(list);
    let mut job = egui::text::LayoutJob::default();
    finding_explain::append_explained(&mut job, &shown, more, font, strong, text);
    job.wrap.max_width = TIP_WIDTH;
    job
}

/// What a Path cell's marks mean, for its hover (findings are explained on
/// the Findings column's mark).
fn mark_meaning(s: &FlowSummary) -> Option<String> {
    let mut parts = Vec::new();
    if s.req_edit.is_edited() || s.res_edit.is_edited() {
        parts.push("✎ Edited before it went on (the inspector shows the original)".to_string());
    }
    if s.origin != Origin::Device {
        parts.push("↻ Sent by you".to_string());
    }
    if is_websocket(s) {
        parts.push("⇄ WebSocket (the Messages tab shows its messages)".to_string());
    }
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// What a flow's Findings cell shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingMark {
    /// No findings (technologies are not findings).
    None,
    /// Info findings only: a small hollow circle, muted.
    Info,
    /// A finding of Low severity or above: `⚑`.
    Flagged,
}

impl FindingMark {
    /// The mark of a flow with `list` as its findings.
    pub fn of(list: &[aemu_core::Finding]) -> FindingMark {
        if list
            .iter()
            .any(|f| f.severity() != aemu_core::Severity::Info)
        {
            FindingMark::Flagged
        } else if list.is_empty() {
            FindingMark::None
        } else {
            FindingMark::Info
        }
    }
}

/// The highest severity among `list` as a sort rank (0: no findings).
fn severity_rank(list: &[aemu_core::Finding]) -> u8 {
    use aemu_core::Severity;
    list.iter()
        .map(|f| match f.severity() {
            Severity::Info => 1,
            Severity::Low => 2,
            Severity::Medium => 3,
            Severity::High => 4,
        })
        .max()
        .unwrap_or(0)
}

/// The text of column `col` (in [`columns`] order) for one flow, without
/// findings (tests).
#[cfg(test)]
pub fn cell_text(s: &FlowSummary, col: usize, api: u32, system_trusted: bool) -> String {
    cell_text_marked(s, col, api, system_trusted, FindingMark::None)
}

/// [`cell_text`], the Findings cell `⚑` when `mark` is
/// [`FindingMark::Flagged`] (the Info mark is painted, not written).
pub fn cell_text_marked(
    s: &FlowSummary,
    col: usize,
    api: u32,
    system_trusted: bool,
    mark: FindingMark,
) -> String {
    match col {
        0 => clock(s),
        1 => plain(&s.device),
        2 => app_cell(s),
        3 => plain(&s.method),
        4 => plain(&s.host),
        FINDINGS_COL if mark == FindingMark::Flagged => "⚑".to_owned(),
        FINDINGS_COL | EDITED_COL => String::new(),
        PATH_COL => format!("{}{}", path_marks(s), plain(&s.path)),
        8 => status_text(s, api, system_trusted),
        9 => kind_label(flow_kind(s)).to_string(),
        10 => s.content_type.as_deref().map(plain).unwrap_or_default(),
        11 if s.transport == Transport::Udp => QUIC_LABEL.to_string(),
        11 => s
            .protocol
            .map(|p| p.label().to_string())
            .unwrap_or_default(),
        12 => format_bytes(s.req_size),
        13 => format_bytes(s.res_size),
        14 => duration(s.duration_ms),
        _ => String::new(),
    }
}

/// The App cell: the name with "(inferred)" unless the app's redirect sent
/// the connection (certain, D21.8); "unknown" makes no claim either way.
pub fn app_cell(s: &FlowSummary) -> String {
    match s.package.as_deref() {
        None | Some("unknown") => "unknown".to_owned(),
        Some(name) if s.app_source == AppSource::Redirect => plain(name),
        Some(name) => format!("{} (inferred)", plain(name)),
    }
}

/// The Traffic tab's line about the device's redirected apps: each one's
/// label and its count of other ports (D21.4), plain.
pub fn redirect_line(rows: &[aemu_core::RedirectRow]) -> String {
    let apps: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{} ({})",
                super::redirect::shown_label(r),
                super::redirect::other_ports_line(r.other_ports)
            )
        })
        .collect();
    format!("Sent through the proxy: {}", apps.join("; "))
}

/// The hover text of a cell, where the cell may be cut or says more (the
/// Findings cell's tip is [`findings_tip`]).
fn cell_hover(s: &FlowSummary, col: usize, api: u32, system_trusted: bool) -> Option<String> {
    let long = |t: &str| sanitize_line(&truncate(t, HOVER_CHARS), false);
    match col {
        2 if s.app_source == AppSource::Redirect => Some(format!(
            "{} (sent by the app's redirect: certain)",
            long(s.package_label())
        )),
        2 => Some(format!(
            "{} (inferred: a best guess)",
            long(s.package_label())
        )),
        4 => Some(long(&s.host)),
        EDITED_COL => edit_hover(s),
        PATH_COL => Some(match mark_meaning(s) {
            Some(meaning) => format!("{}\n{meaning}", long(&s.url())),
            None => long(&s.url()),
        }),
        8 => match &s.state {
            FlowState::Error(e) => Some(long(e)),
            FlowState::TlsRejected => Some(tls_rejected_label(api, system_trusted).to_string()),
            _ => None,
        },
        10 => s.content_type.as_deref().map(long),
        _ => None,
    }
}

/// A dropdown of `(label, value)` choices for the plain `key:` token
/// (`None`: any).
fn choice_combo(
    ui: &mut Ui,
    salt: (&str, &str),
    choices: &[(&str, Option<&str>)],
    current: Option<&str>,
    key: &str,
    q: &mut String,
) {
    let shown = choices.iter().find(|(_, v)| *v == current).map_or_else(
        || {
            current
                .map(|c| sanitize_line(&truncate(c, 20), false))
                .unwrap_or_default()
        },
        |(l, _)| (*l).to_string(),
    );
    egui::ComboBox::from_id_salt(salt)
        .selected_text(shown)
        .width(100.0)
        .show_ui(ui, |ui| {
            for (label, value) in choices {
                if ui.selectable_label(*value == current, *label).clicked() {
                    *q = filt::set_choice(q, key, *value);
                }
            }
        });
}

/// What the Kind column says.
pub fn kind_label(kind: FlowKind) -> &'static str {
    match kind {
        FlowKind::Html => "HTML",
        FlowKind::Script => "Script",
        FlowKind::Css => "CSS",
        FlowKind::Image => "Image",
        FlowKind::Font => "Font",
        FlowKind::Media => "Media",
        FlowKind::Json => "JSON",
        FlowKind::Xml => "XML",
        FlowKind::Doc => "Text",
        FlowKind::Binary => "Binary",
        FlowKind::Other => "Other",
    }
}

/// The Columns menu's button that forgets the device's own view settings.
pub const RESET_DEVICE_VIEW: &str = "Reset this device's view";
const RESET_DEVICE_VIEW_HOVER: &str = "Forget the view settings saved for this device: the columns \
     and the Filters panel follow the shared settings again";

/// What the Columns menu asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColAction {
    Set(usize, bool),
    Reset,
    /// "Reset this device's view": the device's own choices go.
    ResetDevice,
}

/// The Columns menu (the toolbar's button and a right-click on a column
/// title): a checkbox per column, then Reset columns. `on` are the columns
/// that are on; the last one can't be turned off.
fn columns_menu(ui: &mut Ui, on: &[usize]) -> Option<ColAction> {
    let mut action = None;
    for (i, c) in columns().iter().enumerate() {
        let mut checked = on.contains(&i);
        let last = checked && on.len() == 1;
        let response = ui
            .add_enabled(!last, egui::Checkbox::new(&mut checked, c.title))
            .on_disabled_hover_text("At least one column stays on");
        if response.changed() {
            action = Some(ColAction::Set(i, checked));
        }
    }
    ui.separator();
    if ui.button("Reset columns").clicked() {
        action = Some(ColAction::Reset);
        ui.close();
    }
    if ui
        .button(RESET_DEVICE_VIEW)
        .on_hover_text(RESET_DEVICE_VIEW_HOVER)
        .clicked()
    {
        action = Some(ColAction::ResetDevice);
        ui.close();
    }
    action
}

/// The views of the Traffic tab (the strip at its top): those in
/// [`TrafficMode::SHOWN`], and Compare while a comparison is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficMode {
    #[default]
    Flows,
    Intercept,
    Repeater,
    Findings,
    Map,
    Timeline,
    TlsRejections,
    Compare,
}

impl TrafficMode {
    /// The views the strip offers.
    pub const SHOWN: [TrafficMode; 7] = [
        TrafficMode::Flows,
        TrafficMode::Intercept,
        TrafficMode::Repeater,
        TrafficMode::Findings,
        TrafficMode::Map,
        TrafficMode::Timeline,
        TrafficMode::TlsRejections,
    ];

    /// The strip's label.
    pub fn label(self) -> &'static str {
        match self {
            TrafficMode::Flows => "Flows",
            TrafficMode::Intercept => "Intercept",
            TrafficMode::Repeater => "Repeater",
            TrafficMode::Findings => "Findings",
            TrafficMode::Map => "Map",
            TrafficMode::Timeline => "Timeline",
            TrafficMode::TlsRejections => "TLS rejections",
            TrafficMode::Compare => "Compare",
        }
    }

    /// What the view shows (the strip's hover).
    fn hover(self) -> &'static str {
        match self {
            TrafficMode::Flows => "The recorded requests and responses",
            TrafficMode::Intercept => "Paused requests, to edit, forward or drop",
            TrafficMode::Repeater => "Edit requests and send them again",
            TrafficMode::Findings => "What passive checks found, by kind and app",
            TrafficMode::Map => "The endpoints seen, by app, host, path and method",
            TrafficMode::Timeline => {
                "One app's requests and its app events from Logcat, in time order"
            }
            TrafficMode::TlsRejections => {
                "Apps that refused the proxy's certificate, with a likely reason and unpinning"
            }
            TrafficMode::Compare => "Two requests or responses compared, line by line",
        }
    }
}

/// The pause condition "Pause requests like this" sets for `s`: its host
/// and its path (without the query).
pub fn like_this_query(s: &FlowSummary) -> String {
    // Control characters would make the condition unusable; the whole
    // condition stays within the query limit (the path is a substring
    // test, so a cut one still matches).
    let plain = |t: &str, max: usize| -> String {
        t.chars().filter(|c| !c.is_control()).take(max).collect()
    };
    let mut q = filt::token(false, "host", &plain(&s.host, MAX_QUERY_CHARS - 7));
    let path = s.path.split(['?', '#']).next().unwrap_or_default();
    if !path.is_empty() && path != "/" {
        // " path:" and two quotes.
        let room = MAX_QUERY_CHARS.saturating_sub(q.chars().count() + 8);
        let path = plain(path, room);
        if !path.is_empty() {
            q.push(' ');
            q.push_str(&filt::token(false, "path", &path));
        }
    }
    q
}

/// The collapsible section under the filter: the Filters grid, then the
/// quick filters, columns, exports and proxy tools.
pub const FILTERS_AND_TOOLS: &str = "Filters and tools";
/// Clears the recorded flows (after a confirmation).
pub const CLEAR_FLOWS: &str = "Clear flows";

/// The section's title: its name and how many filter tokens are on.
pub fn filters_title(active: usize) -> String {
    if active > 0 {
        format!("{FILTERS_AND_TOOLS} ({active})")
    } else {
        FILTERS_AND_TOOLS.to_string()
    }
}

/// Beside the app picker when it can be used.
pub const APP_PICKER_NOTE: &str = "Adds package: to the filter; app names are a best guess.";

/// A meaning or reason in the Filters panel, as small muted text (never
/// only on hover).
fn filter_note(ui: &mut Ui, text: &str) {
    let color = crate::theme::palette_of(ui).muted;
    ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
}

/// Under a Filters row: the typed tokens its controls can't show, if any.
fn typed_line(ui: &mut Ui, query: &str, row: filt::Row) {
    let tokens: Vec<String> = filt::typed_tokens(query, row)
        .iter()
        .map(|t| sanitize_line(&truncate(t, 60), false))
        .collect();
    if !tokens.is_empty() {
        filter_note(ui, &filt::typed_note(&tokens));
    }
}

/// The banner's button that clears the Flows filter.
pub const CLEAR_FILTER: &str = "Clear filter";

/// The banner's hover text (what a click does; Enter does the same).
pub const FILTER_BANNER_HOVER: &str = "Show this filter in Flows, with Filters and tools open";
/// The most characters of the query the banner shows.
pub const BANNER_QUERY_CHARS: usize = 80;

/// The banner over Findings, Map and Timeline while the Flows filter is
/// on: the query (made plain and cut) and how many flows pass it.
pub fn filter_banner_text(query: &str, shown: usize, total: usize) -> String {
    let query = sanitize_line(&truncate(query.trim(), BANNER_QUERY_CHARS), false);
    format!("Filter on: {query} · showing {shown} of {total} flows")
}

/// The filter banner's widget id in window `id` (it takes the keyboard
/// focus).
pub fn filter_banner_id(id: &str) -> Id {
    Id::unique(("traffic-filter-banner", id))
}

/// What the Findings tab's badge counts: the findings of Low severity and
/// above (Info is left out: it would swamp the count), the same number the
/// Findings view's line starts with.
pub type BadgeCount = super::findings::FindingsCount;

impl BadgeCount {
    /// The most severe level counted (`None`: nothing counted).
    pub fn top(self) -> Option<aemu_core::Severity> {
        use aemu_core::Severity;
        if self.high > 0 {
            Some(Severity::High)
        } else if self.medium > 0 {
            Some(Severity::Medium)
        } else if self.low > 0 {
            Some(Severity::Low)
        } else {
            None
        }
    }

    /// The number the badge shows ("999+" past 999).
    pub fn text(self) -> String {
        badge_text(self.total())
    }

    /// The hover: "3 high, 5 medium, 12 low (Info not counted)".
    pub fn breakdown(self) -> String {
        let parts: Vec<String> = [
            (self.high, "high"),
            (self.medium, "medium"),
            (self.low, "low"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, word)| format!("{n} {word}"))
        .collect();
        format!("{} (Info not counted)", parts.join(", "))
    }
}

/// A count as the badge shows it: at most "999+".
pub fn badge_text(n: usize) -> String {
    if n > 999 {
        "999+".to_owned()
    } else {
        n.to_string()
    }
}

/// The badge's fill and text colours for its most severe level (the number
/// is always written, so colour is never the only sign).
pub fn badge_colors(
    top: aemu_core::Severity,
    p: &crate::theme::Palette,
) -> (egui::Color32, egui::Color32) {
    use aemu_core::Severity;
    match top {
        Severity::High => (p.bad, p.on_accent),
        Severity::Medium => (p.warn_text, p.on_accent),
        Severity::Low | Severity::Info => (p.accent, p.on_accent),
    }
}

/// The badge after the Findings tab: a small rounded pill holding the
/// count, coloured by the most severe level counted.
fn findings_pill(ui: &mut Ui, badge: BadgeCount) -> egui::Response {
    let p = crate::theme::palette_of(ui);
    let top = badge.top().unwrap_or(aemu_core::Severity::Low);
    let (fill, ink) = badge_colors(top, &p);
    let font = egui::TextStyle::Small.resolve(ui.style());
    let galley = ui.painter().layout_no_wrap(badge.text(), font, ink);
    let size = vec2(
        (galley.size().x + 10.0).max(galley.size().y + 4.0),
        galley.size().y + 4.0,
    );
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::same(u8::MAX), fill);
    let at = rect.center() - galley.size() / 2.0;
    ui.painter().galley(at, galley, ink);
    response
}

/// What the badge count was made from: the findings (epoch, version), the
/// rows, the scope and the Flows filter.
type BadgeKey = (u64, u64, u64, bool, String, u64, (u64, u64));

/// One number for a cache key made of several counters: a hash of them as a
/// tuple (never a sum, which two different states can share).
fn key_hash(key: impl std::hash::Hash) -> u64 {
    use std::hash::{BuildHasher, BuildHasherDefault};
    BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default().hash_one(key)
}

/// The Intercept view counts as visible this long after it was drawn.
const SHOWN_FOR: std::time::Duration = std::time::Duration::from_secs(2);

/// What of the device's held Intercept items the app should pull now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldPull {
    Nothing,
    /// Only how many there are (for the strip and the Flows line).
    Count,
    /// The list (light views), for the Intercept view on screen.
    List,
}

/// The table's columns this pass: those that are on (`cols`), their
/// indices into [`columns`] (`map`), what fits, and the sorted one.
struct TableView<'a> {
    cols: &'a [Col<'static>],
    map: &'a [usize],
    fit: &'a table::Fit,
    sort_col: Option<usize>,
}

/// The table order cache: which rows, for which view of them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShownKey {
    version: u64,
    query: String,
    sort: (SortKey, bool),
    all_devices: bool,
    device: String,
    /// Bumped whenever the search results change.
    search: u64,
    /// Bumped whenever the findings change (0 while the query names none).
    findings: u64,
}

/// An export or session action sent to the core (after its picker).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    Har,
    SaveSession,
    OpenSession,
    Findings,
    Endpoints,
}

/// An entry of a row's context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowAction {
    CopyUrl,
    CopyCurl,
    ExportHar,
    PauseLike,
    SendToRepeater,
    LogcatAround,
    Compare,
}

#[derive(Debug)]
pub struct TrafficView {
    /// Every row of the store shown, by id (oldest first).
    rows: Vec<FlowSummary>,
    /// Where the next pull continues.
    next_seq: u64,
    /// The store's epoch from the core (`CoreHandle::flows`): a new one is
    /// another store.
    store_epoch: u64,
    /// The store's own epoch (`Pull::epoch`): a new one means it was cleared.
    flow_epoch: u64,
    query_text: String,
    /// CONNECT checked by TLS rejected or Scheme tunnel, not by the user:
    /// turning that control off unchecks it again.
    connect_auto: filt::ConnectAuto,
    query: FlowQuery,
    /// Bumped whenever the query changes (the Findings, Map and Timeline
    /// views follow it and are built again at once).
    query_gen: u64,
    errors: Vec<QueryError>,
    /// The sort key and whether descending.
    sort: (SortKey, bool),
    /// Show every device's flows, not only this device's.
    all_devices: bool,
    selected: BTreeSet<FlowId>,
    focus: Option<FlowId>,
    /// "Auto scroll" is checked: each time flows arrive the table scrolls
    /// so the newest is in view (see [`FollowEnd`]), even while the user
    /// browses; only the scroll moves, never the selection.
    auto_scroll: bool,
    /// Where a Shift-click range starts.
    anchor: Option<FlowId>,
    /// A pull happened since the view was made or reset.
    pulled: bool,
    /// Bumped whenever `rows` changes.
    version: u64,
    /// Rows were added or updated since the table was last drawn.
    new_rows: bool,
    /// The newest flow the table showed in its last pass: Auto scroll moves
    /// only when the rows shown have a newer one (not for flows another
    /// device, the filter or the hidden tunnels keep out).
    newest_shown: Option<FlowId>,
    /// The rows in table order, and for which view.
    shown: Option<(ShownKey, Vec<usize>)>,
    /// The Traffic choices in use (columns, Filters panel).
    prefs: TrafficPrefs,
    /// The settings' choices last taken in (taken in again only when they
    /// change: the tab's own changes come back the same).
    prefs_in: Option<TrafficPrefs>,
    /// The columns and the Filters panel are this device's own (changed in
    /// its window, or kept from an earlier run): the settings' (shared)
    /// choices no longer replace them, and they are kept for the device.
    device_prefs: bool,
    /// "Reset this device's view" was clicked; the window takes it.
    reset_view: bool,
    /// A Filters text field being typed in, and its text (kept as typed;
    /// the query gets it trimmed).
    editing: Option<(&'static str, String)>,
    /// The unit of each empty size field: response min, max, request min,
    /// max.
    units: [Unit; 4],
    /// The flows the tab shows (live or a saved session) and their epoch.
    source: Option<(Arc<FlowStore>, u64)>,
    /// A proxy switch was asked for and not answered yet.
    pending: bool,
    /// The saved session shown, if any (its file name, plain text).
    session: Option<String>,
    /// The Frida traces Save session would include (see
    /// [`TrafficView::set_traces`]): the window's device and how many.
    traces: (String, usize),
    /// "Include Frida traces (N)" is ticked (on unless the user unticks it).
    include_traces: bool,
    /// Clear was clicked: waiting for the confirmation.
    confirm_clear: bool,
    /// The Raw capture section is open.
    capture_open: bool,
    /// How tall the Certificate, Raw capture and Match & Replace bodies
    /// were when last drawn (the footer gives an open one that much, up to its cap).
    footer_want: [f32; 3],
    /// The inspector of the focused flow.
    pub inspector: Inspector,
    /// The highlight words in use (the window's), for the table's cells.
    highlighter: Arc<Highlighter>,
    /// The Host and Path cells' marks, by (flow, row version, column).
    pub(crate) cell_marks: MarkCache<(FlowId, u64, usize)>,
    /// A file picker asked for (handed to the window at the end of a pass).
    pick: Option<Pick>,
    /// Text for the clipboard (handed to egui at the end of a pass).
    copy: Option<String>,
    /// The last text handed to the clipboard (tests).
    #[cfg(test)]
    copied: Option<String>,
    /// The credentials dialog.
    dialog: Option<CredDialog>,
    /// A credentials check running on a worker thread.
    checking: Option<Receiver<(Vec<FlowId>, u64, CredentialCheck)>>,
    /// The export or session action whose answer is awaited.
    awaiting: Option<Awaiting>,
    /// The flows a filtered export holds, and of how many in its scope.
    export_counts: Option<(usize, usize)>,
    /// What the last export, copy or session action said: `(ok, text)`.
    action: Option<(bool, String)>,
    /// The table's share of the room above the Raw capture section.
    split: f32,
    pub nav: ListNav,
    pub capture: CaptureView,
    /// The device's proxy as the core last said.
    pub proxy: ProxyStatus,
    /// What the device's apps can reach on this computer.
    pub isolation: Option<HostIsolation>,
    /// A notice about the device's proxy (dismissible), plain text.
    pub notice: Option<String>,
    /// The device runs.
    pub running: bool,
    /// The device's per-app redirects (M7 F21), memory only.
    pub redirects: Vec<aemu_core::RedirectRow>,
    /// The device's API level (for the TLS-rejected label).
    pub api: u32,
    /// The device trusts its certificate as a system CA.
    pub system_trusted: bool,
    /// The Certificate section (and the warning over the table).
    pub cert: CertSection,
    /// Remove HSTS is on for the device (as the core last said).
    hsts_on: bool,
    /// Why the last Remove HSTS switch failed, plain text.
    hsts_error: Option<String>,
    /// The view shown (the strip at the top).
    mode: TrafficMode,
    /// The Intercept view.
    pub intercept: InterceptView,
    /// The Match & Replace section (a footer row).
    pub rules: RulesSection,
    /// The Repeater view (its tabs live as long as this window).
    pub repeater: RepeaterView,
    /// The device's held items (light views) as last pulled.
    held: Vec<HeldView>,
    /// Only the count was pulled since the list changed: the list is to
    /// be pulled once the Intercept view shows.
    list_stale: bool,
    /// When the Intercept view was last drawn.
    intercept_drawn: Option<Instant>,
    /// The content tokens the core searches for this window (sent with
    /// `ProxyCommand::Search`), if any.
    search_asked: Option<String>,
    /// The core's search as last pulled (`CoreHandle::flow_search`).
    search: Option<SearchSnapshot>,
    /// `Event::SearchProgress` came: pull the search again.
    search_stale: bool,
    /// Bumped whenever the search or its results change.
    search_seq: u64,
    /// The store epoch the search was asked for.
    search_epoch: u64,
    /// The core's findings as last pulled (`CoreHandle::findings`), and
    /// the kinds of each flow from them.
    findings: Option<Arc<FindingsSnapshot>>,
    finding_tags: HashMap<FlowId, Vec<FindingTag>>,
    /// `Event::FindingsChanged` came: pull the findings again.
    findings_stale: bool,
    /// Bumped whenever the findings change.
    findings_seq: u64,
    /// The Findings view.
    findings_view: FindingsView,
    /// The Findings tab's badge count, and what it was made from.
    badge: Option<(BadgeKey, BadgeCount)>,
    /// The Map view.
    endpoints_view: EndpointsView,
    /// The Timeline view.
    pub timeline: TimelineView,
    /// What the Timeline view asked of the panel (Logcat, the clock).
    timeline_request: Option<TimelineAction>,
    /// The TLS rejections view.
    pub tls: TlsRejectView,
    /// "Download Frida first" was clicked: the panel opens the Frida tab.
    open_frida: bool,
    /// "Show Logcat around this" was picked on this flow (the panel does it).
    logcat_around: Option<FlowSummary>,
    /// The comparison open (Compare is in the strip while there is one).
    compare: Option<CompareView>,
    /// The view Back returns to from Compare.
    compare_back: TrafficMode,
}

/// What the table knows from the core: the body search (a row whose
/// content isn't known (yet) is hidden) and the findings (of the store
/// shown only; a flow not checked yet has none).
struct TableFacts<'a> {
    search: Option<&'a SearchSnapshot>,
    findings: Option<&'a HashMap<FlowId, Vec<FindingTag>>>,
    /// The technologies of each flow (`finding:technology` only).
    tech: Option<&'a HashMap<FlowId, Vec<aemu_core::Finding>>>,
}

impl FlowFacts for TableFacts<'_> {
    fn content_match(&self, id: FlowId) -> Option<bool> {
        self.search
            .filter(|s| s.matched.contains(&id))
            .map(|_| true)
    }

    fn findings(&self, id: FlowId) -> Option<&[FindingTag]> {
        self.findings?.get(&id).map(Vec::as_slice)
    }

    fn technology(&self, id: FlowId) -> bool {
        self.tech.is_some_and(|t| t.contains_key(&id))
    }
}

/// The content tokens of `query` (`body:`, `header:`, `req:`, `res:`, also
/// negated), as typed: what the core searches for.
pub fn content_tokens(query: &str) -> String {
    query_tokens(query)
        .into_iter()
        .filter(|raw| flow_token(raw).is_some_and(|t| CONTENT_KEYS.contains(&t.key.as_str())))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `n` and the noun, singular or plural.
fn count_of(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The line under the filter while it has content keys: what the search
/// is doing (sentence case), and whether Stop applies.
pub fn search_line(snap: Option<&SearchSnapshot>) -> (String, bool) {
    let Some(s) = snap else {
        return (SEARCH_STARTING.to_string(), true);
    };
    let matches = count_of(s.matched.len(), "match", "matches");
    if !s.done {
        return (
            format!(
                "Searching bodies and headers: {} of {}",
                s.checked,
                count_of(s.total, "flow", "flows")
            ),
            true,
        );
    }
    if s.checked < s.total {
        return (
            format!(
                "Search stopped after {} of {}: {matches}",
                s.checked,
                count_of(s.total, "flow", "flows")
            ),
            false,
        );
    }
    (
        format!("Searched {}: {matches}", count_of(s.total, "flow", "flows")),
        false,
    )
}

/// What the unsearchable count says, if there are any.
pub fn unsearchable_line(n: usize) -> Option<String> {
    (n > 0).then(|| {
        let verb = if n == 1 {
            "it never matches"
        } else {
            "they never match"
        };
        format!(
            "{} couldn't be searched (compressed with brotli, zstd or another encoding, damaged, or no longer stored), so {verb}",
            count_of(n, "body", "bodies")
        )
    })
}

impl Default for TrafficView {
    fn default() -> Self {
        TrafficView {
            rows: Vec::new(),
            next_seq: 0,
            store_epoch: 0,
            flow_epoch: 0,
            query_text: filt::DEFAULT_QUERY.to_string(),
            connect_auto: filt::ConnectAuto::default(),
            query: FlowQuery::parse(filt::DEFAULT_QUERY).0,
            query_gen: 0,
            errors: Vec::new(),
            sort: (SortKey::Time, false),
            all_devices: false,
            selected: BTreeSet::new(),
            focus: None,
            auto_scroll: true,
            anchor: None,
            pulled: false,
            version: 0,
            new_rows: false,
            newest_shown: None,
            shown: None,
            prefs: TrafficPrefs::default(),
            prefs_in: None,
            device_prefs: false,
            reset_view: false,
            editing: None,
            units: [Unit::B; 4],
            source: None,
            pending: false,
            session: None,
            traces: (String::new(), 0),
            include_traces: true,
            confirm_clear: false,
            capture_open: false,
            footer_want: [FOOTER_BODY_CAP; 3],
            inspector: Inspector::default(),
            highlighter: Arc::new(Highlighter::empty()),
            cell_marks: MarkCache::new(),
            pick: None,
            copy: None,
            #[cfg(test)]
            copied: None,
            dialog: None,
            checking: None,
            awaiting: None,
            export_counts: None,
            action: None,
            split: 0.45,
            nav: ListNav::default(),
            capture: CaptureView::new(),
            proxy: ProxyStatus::default(),
            isolation: None,
            notice: None,
            running: false,
            redirects: Vec::new(),
            api: 0,
            system_trusted: false,
            cert: CertSection::default(),
            hsts_on: false,
            hsts_error: None,
            mode: TrafficMode::Flows,
            intercept: InterceptView::default(),
            rules: RulesSection::default(),
            repeater: RepeaterView::default(),
            held: Vec::new(),
            list_stale: false,
            intercept_drawn: None,
            search_asked: None,
            search: None,
            search_stale: false,
            search_seq: 0,
            search_epoch: 0,
            findings: None,
            finding_tags: HashMap::new(),
            // A new window pulls the findings there are at once.
            findings_stale: true,
            findings_seq: 0,
            findings_view: FindingsView::default(),
            badge: None,
            endpoints_view: EndpointsView::default(),
            timeline: TimelineView::default(),
            timeline_request: None,
            tls: TlsRejectView::default(),
            open_frida: false,
            logcat_around: None,
            compare: None,
            compare_back: TrafficMode::Flows,
        }
    }
}

impl TrafficView {
    /// The view shown.
    pub fn mode(&self) -> TrafficMode {
        self.mode
    }

    /// Shows view `m` (Compare only while a comparison is open).
    pub fn set_mode(&mut self, m: TrafficMode) {
        if m == TrafficMode::Compare && self.compare.is_none() {
            return;
        }
        self.mode = m;
    }

    /// The views the strip offers now.
    pub fn strip_modes(&self) -> Vec<TrafficMode> {
        let mut modes = TrafficMode::SHOWN.to_vec();
        if self.compare.is_some() {
            modes.push(TrafficMode::Compare);
        }
        modes
    }

    /// The two flows chosen, the older first, when exactly two are (both
    /// rows of the store shown).
    pub fn compare_pair(&self) -> Option<(FlowId, FlowId)> {
        let mut ids = self.selected.iter().copied();
        match (ids.next(), ids.next(), ids.next()) {
            (Some(a), Some(b), None) if self.row_of(a).is_some() && self.row_of(b).is_some() => {
                Some((a.min(b), a.max(b)))
            }
            _ => None,
        }
    }

    /// The row of flow `id`, if it is shown.
    fn row_of(&self, id: FlowId) -> Option<&FlowSummary> {
        self.rows.iter().find(|r| r.id == id)
    }

    /// Compare: the two flows chosen open in the Compare view; `false`
    /// unless exactly two are chosen.
    pub fn compare_selected(&mut self) -> bool {
        let (Some((a, b)), Some((store, _))) = (self.compare_pair(), self.source.clone()) else {
            return false;
        };
        let title = |v: &TrafficView, id: FlowId| {
            v.row_of(id).map_or_else(String::new, |r| {
                format!("Flow {}: {} {}", id.0, r.method, r.url())
            })
        };
        let titles = [title(self, a), title(self, b)];
        self.open_compare(
            CompareView::new(titles, CompareSource::Flows { store, a, b }),
            TrafficMode::Flows,
        );
        true
    }

    /// Opens `view` in Compare (replacing one open); Back returns to `back`.
    pub fn open_compare(&mut self, view: CompareView, back: TrafficMode) {
        self.compare = Some(view);
        self.compare_back = back;
        self.set_mode(TrafficMode::Compare);
    }

    /// Back: the comparison closes and the view it came from shows.
    pub fn close_compare(&mut self) {
        self.compare = None;
        if self.mode == TrafficMode::Compare {
            self.mode = self.compare_back;
        }
    }

    /// Whether the Intercept view is on screen (drawn lately).
    fn intercept_visible(&self, now: Instant) -> bool {
        self.mode == TrafficMode::Intercept
            && self
                .intercept_drawn
                .is_some_and(|t| now.saturating_duration_since(t) <= SHOWN_FOR)
    }

    /// What to pull after the held items changed (`InterceptChanged`,
    /// `InterceptState`): the list while the Intercept view shows, else
    /// only the count; nothing otherwise (the countdown ticks locally).
    pub fn held_pull(&mut self, now: Instant) -> HeldPull {
        let changed = self.intercept.take_stale();
        if self.intercept_visible(now) {
            if changed || self.list_stale {
                self.list_stale = false;
                return HeldPull::List;
            }
        } else if changed {
            self.list_stale = true;
            return HeldPull::Count;
        }
        HeldPull::Nothing
    }

    /// The device's held items (light views), pulled at `now`.
    pub fn set_held(&mut self, held: Vec<HeldView>, now: Instant) {
        self.intercept.held_changed(&held, now);
        self.held = held;
    }

    /// How many items the device holds (pulled without the list).
    pub fn set_held_count(&mut self, n: usize) {
        self.intercept.set_waiting(n);
    }

    /// The open item whose body text the app should fetch (once).
    pub fn take_body_wanted(&mut self) -> Option<HeldId> {
        self.intercept.take_body_wanted()
    }

    /// The fetched item with its body (`None`: gone).
    pub fn set_held_body(&mut self, id: HeldId, full: Option<HeldView>) {
        self.intercept.body_arrived(id, full);
    }

    /// The saved Match & Replace rules from the live settings.
    pub fn set_rules_settings(&mut self, s: &MatchReplaceSettings) {
        self.rules.set_saved(&s.rules);
    }

    /// The Intercept settings from the live settings.
    pub fn set_intercept_settings(&mut self, s: &InterceptSettings) {
        self.intercept.set_settings(s);
    }

    /// "Pause requests like this" on row `s`: the pause condition becomes
    /// its host and path, requests are paused, Intercept goes on and its
    /// view shows.
    pub fn pause_like_this(&mut self, id: &str, s: &FlowSummary, out: &mut Vec<Command>) {
        let mut settings = self.intercept.settings();
        settings.pause_when = like_this_query(s);
        settings.requests = true;
        self.intercept.send_settings(settings, out);
        if !self.intercept.on && self.running {
            out.push(Command::Intercept(InterceptCommand::On(id.to_string())));
        }
        self.set_mode(TrafficMode::Intercept);
    }

    /// Send to Repeater: flow `id` of the store shown opens in a new
    /// Repeater tab, which shows; a refusal is said on the action line.
    pub fn send_to_repeater(&mut self, id: FlowId) {
        let Some((store, epoch)) = self.source.clone() else {
            return;
        };
        match self.repeater.open_flow(&store, epoch, id) {
            Ok(()) => self.set_mode(TrafficMode::Repeater),
            Err(why) => self.say(false, why),
        }
    }

    /// Shows flow `id` in Flows: the view switches, the flow is the one
    /// chosen and the table scrolls to it. A filter that hides it goes.
    pub fn show_flow(&mut self, device: &str, id: FlowId) {
        self.set_mode(TrafficMode::Flows);
        self.selected = BTreeSet::from([id]);
        self.focus = Some(id);
        self.anchor = Some(id);
        let shown = |v: &mut TrafficView| {
            v.visible(device)
                .iter()
                .any(|&i| v.rows.get(i).is_some_and(|r| r.id == id))
        };
        if !shown(self) {
            self.set_query(filt::DEFAULT_QUERY);
            if !shown(self) {
                self.set_query("");
            }
        }
        self.nav.reveal = true;
    }

    /// A highlight match's place: flow `id` is shown as [`show_flow`]
    /// shows it (a filter that hides it goes), and the inspector opens on
    /// the part matched: the URL on the Overview (under the request line),
    /// headers and bodies on their tab and side. Says why when the flow
    /// still isn't listed.
    ///
    /// [`show_flow`]: Self::show_flow
    pub fn show_flow_part(
        &mut self,
        device: &str,
        id: FlowId,
        part: FlowPart,
    ) -> Result<(), &'static str> {
        // The table may not have taken the flow in yet.
        if let Some((store, epoch)) = self.source.clone() {
            self.pull(&store, epoch);
        }
        // A jump that fails leaves the window as it was: the filter, the
        // view and the chosen rows.
        let query = self.query_text.clone();
        let connect_auto = self.connect_auto;
        let mode = self.mode;
        let chosen = (self.selected.clone(), self.focus, self.anchor);
        let reveal = self.nav.reveal;
        self.show_flow(device, id);
        let listed = self
            .visible(device)
            .iter()
            .any(|&i| self.rows.get(i).is_some_and(|r| r.id == id));
        if !listed {
            self.set_query(&query);
            self.connect_auto = connect_auto;
            self.mode = mode;
            (self.selected, self.focus, self.anchor) = chosen;
            self.nav.reveal = reveal;
            return Err(super::highlights::FLOW_NOT_LISTED);
        }
        let (tab, side) = match part {
            FlowPart::Url => (InspectTab::Overview, None),
            FlowPart::RequestHeaders => (InspectTab::Headers, Some(Side::Request)),
            FlowPart::ResponseHeaders => (InspectTab::Headers, Some(Side::Response)),
            FlowPart::RequestBody => (InspectTab::Body, Some(Side::Request)),
            FlowPart::ResponseBody => (InspectTab::Body, Some(Side::Response)),
        };
        self.inspector.show_part(id, tab, side);
        Ok(())
    }

    /// The highlight words to mark the table and the inspector with.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        self.highlighter = Arc::clone(hl);
        self.inspector.highlighter = Arc::clone(hl);
        self.findings_view.highlighter = Arc::clone(hl);
    }

    /// Whether "Download Frida first" was clicked (once).
    pub fn take_open_frida(&mut self) -> bool {
        std::mem::take(&mut self.open_frida)
    }

    /// As a click on "Download Frida first" (tests).
    #[cfg(test)]
    pub fn click_open_frida(&mut self) {
        self.open_frida = true;
    }

    /// What the Timeline view asked of the panel, once.
    pub fn take_timeline_request(&mut self) -> Option<TimelineAction> {
        self.timeline_request.take()
    }

    /// The flow "Show Logcat around this" was picked on, once.
    pub fn take_logcat_around(&mut self) -> Option<FlowSummary> {
        self.logcat_around.take()
    }

    /// Forgets every row (another store, or the store was cleared).
    fn reset_rows(&mut self) {
        self.rows.clear();
        self.next_seq = 0;
        self.selected.clear();
        self.focus = None;
        self.anchor = None;
        self.nav.restore(BTreeSet::new(), None, None);
        self.version += 1;
    }

    /// Takes the rows changed since the last pull: a changed row replaces
    /// the one with its id, rows below the store's oldest are dropped, and
    /// a new store (`store_epoch`) or a cleared one starts over.
    pub fn pull(&mut self, store: &FlowStore, store_epoch: u64) {
        if !self.pulled || store_epoch != self.store_epoch {
            self.reset_rows();
            self.store_epoch = store_epoch;
            self.flow_epoch = 0;
            self.pulled = true;
        }
        let mut changed = false;
        for _ in 0..PULLS_PER_PASS {
            let mut pull = store.summaries_since(self.next_seq, PULL_ROWS);
            if pull.epoch != self.flow_epoch {
                if self.flow_epoch != 0 || !self.rows.is_empty() {
                    self.reset_rows();
                    pull = store.summaries_since(0, PULL_ROWS);
                }
                self.flow_epoch = pull.epoch;
                changed = true;
            }
            let full = pull.rows.len() >= PULL_ROWS;
            for row in pull.rows {
                match self.rows.binary_search_by_key(&row.id, |r| r.id) {
                    Ok(i) => {
                        if self.rows[i].seq != row.seq {
                            self.rows[i] = row;
                            // An update can make a flow match the filter
                            // (its response came): Auto scroll looks again,
                            // and moves only if the newest row shown is
                            // another one now.
                            self.new_rows = true;
                            changed = true;
                        }
                    }
                    Err(i) => {
                        self.rows.insert(i, row);
                        self.new_rows = true;
                        changed = true;
                    }
                }
            }
            self.next_seq = self.next_seq.max(pull.next_seq);
            let gone = self.rows.partition_point(|r| r.id < pull.oldest_id);
            if gone > 0 {
                self.rows.drain(..gone);
                changed = true;
            }
            if !full {
                break;
            }
        }
        if changed {
            self.version += 1;
            let ids: Vec<FlowId> = self.rows.iter().map(|r| r.id).collect();
            let kept = |id: &FlowId| ids.binary_search(id).is_ok();
            self.selected.retain(kept);
            self.focus = self.focus.filter(kept);
            self.anchor = self.anchor.filter(kept);
        }
    }

    /// Every row kept, oldest first.
    #[cfg(test)]
    pub fn rows(&self) -> &[FlowSummary] {
        &self.rows
    }

    /// The rows shown for device `device` (indices into [`Self::rows`]), in
    /// table order: this device's (or every device's) rows that pass the
    /// query, sorted stably.
    pub fn visible(&self, device: &str) -> Vec<usize> {
        let facts = TableFacts {
            search: self.current_search(),
            findings: self.current_tags(),
            tech: self.current_findings().map(|s| &s.tech),
        };
        let picked: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                (self.all_devices || r.device == device) && self.query.matches_with(r, &facts)
            })
            .collect();
        if self.sort == (SortKey::Time, false) && self.in_time_order(&picked) {
            return picked;
        }
        if self.sort.0 == SortKey::Findings {
            // The most severe finding first (descending), stable.
            let by_flow = self.current_findings().map(|s| &s.by_flow);
            let rank = |i: usize| {
                by_flow
                    .and_then(|b| b.get(&self.rows[i].id))
                    .map_or(0, |l| severity_rank(l))
            };
            let mut picked = picked;
            if self.sort.1 {
                picked.sort_by_key(|&i| std::cmp::Reverse(rank(i)));
            } else {
                picked.sort_by_key(|&i| rank(i));
            }
            return picked;
        }
        // `sort_flows` sorts summaries; the id says where each came from.
        let mut sorted: Vec<FlowSummary> = picked.iter().map(|&i| self.rows[i].clone()).collect();
        sort_flows(&mut sorted, self.sort.0, self.sort.1);
        sorted
            .iter()
            .filter_map(|s| self.rows.binary_search_by_key(&s.id, |r| r.id).ok())
            .collect()
    }

    /// Whether `picked` is already sorted by start time.
    fn in_time_order(&self, picked: &[usize]) -> bool {
        picked
            .windows(2)
            .all(|w| self.rows[w[0]].started <= self.rows[w[1]].started)
    }

    /// The table order, computed again only when something it depends on
    /// changed.
    fn shown(&mut self, device: &str) -> Vec<usize> {
        let key = ShownKey {
            version: self.version,
            query: self.query_text.clone(),
            sort: self.sort,
            all_devices: self.all_devices,
            device: device.to_string(),
            search: self.search_seq,
            findings: if self.query.names_findings() || self.sort.0 == SortKey::Findings {
                self.findings_seq
            } else {
                0
            },
        };
        if let Some((k, rows)) = &self.shown
            && *k == key
        {
            return rows.clone();
        }
        let rows = self.visible(device);
        self.shown = Some((key, rows.clone()));
        rows
    }

    /// The settings' Traffic choices: taken in when they changed since
    /// last time.
    /// Whether a saved session is shown instead of the live traffic.
    pub fn session_shown(&self) -> bool {
        self.session.is_some()
    }

    /// The Frida traces a Save session would carry: with the live traffic,
    /// device `device`'s recorded ones; with a session open, that
    /// session's own (the core picks them by what is shown). `count` of
    /// them; Save session offers "Include Frida traces (N)" when there are
    /// any.
    pub fn set_traces(&mut self, device: &str, count: usize) {
        if self.traces.0 != device || self.traces.1 != count {
            self.traces = (device.to_owned(), count);
        }
    }

    pub fn set_prefs(&mut self, prefs: &TrafficPrefs) {
        if self.prefs_in.as_ref() == Some(prefs) {
            return;
        }
        self.prefs_in = Some(prefs.clone());
        // A device with its own saved choices keeps them; the settings'
        // are what a device without them starts with.
        if !self.device_prefs {
            self.prefs = prefs.clone();
        }
    }

    /// The choices kept for the device (see `aemu_core::ui_state`): the
    /// view, the filter, the columns turned off, the sort and the layout.
    ///
    /// Never kept, by owner decision (binding): whether Intercept or the
    /// Match & Replace rules are on (both start off every run), Remove
    /// HSTS (per device, never saved), the Repeater tabs (memory only), and
    /// no flow data, bodies or selections.
    pub fn ui_state(&self) -> aemu_core::TrafficUi {
        let on = self.columns_on();
        let hidden = (0..COLUMN_NAMES.len())
            .filter(|i| !on.contains(i))
            .map(|i| COLUMN_NAMES[i].to_string())
            .collect();
        // Compare is a passing view: it comes back as Flows.
        let view = TrafficMode::SHOWN
            .contains(&self.mode)
            .then(|| format!("{:?}", self.mode));
        // The columns and Filters panel only once they are the device's
        // own; until then they follow the shared settings.
        let own = self.device_prefs;
        aemu_core::TrafficUi {
            view,
            query: Some(self.query_text.clone()),
            filters_open: own.then_some(self.prefs.filters_open),
            hidden_columns: own.then_some(hidden),
            sort: Some(format!("{:?}", self.sort.0)),
            sort_descending: Some(self.sort.1),
            all_devices: Some(self.all_devices),
            split: Some(self.split),
            inspector_tab: Some(format!("{:?}", self.inspector.tab)),
            inspector_side: Some(format!("{:?}", self.inspector.chosen_side())),
            findings_by_category: Some(self.findings_view.by_category()),
            map_find: Some(self.endpoints_view.find_text().to_owned()),
            map_grouping: Some(self.endpoints_view.grouping()),
            timeline_app: self.timeline.picked.clone(),
            auto_scroll: Some(self.auto_scroll),
        }
    }

    /// Takes back the kept choices (the window opens). What no longer
    /// applies (a view, sort, tab or column this version doesn't have, an
    /// app name that isn't one) quietly stays the default; a column this
    /// version added shows.
    pub fn restore_ui(&mut self, s: &aemu_core::TrafficUi) {
        if let Some(m) = super::named(&TrafficMode::SHOWN, s.view.as_deref()) {
            self.set_mode(m);
        }
        if let Some(q) = &s.query {
            // An earlier build's default (`-tunnel:plain`) is today's.
            let q = filt::migrate_query(q);
            self.set_query(&q);
            self.connect_auto = filt::ConnectAuto::installed(&q);
        }
        if let Some(hidden) = &s.hidden_columns {
            // Stored as the settings store them: the hidden ones, known
            // names only, never all of them.
            let off: Vec<String> = COLUMN_NAMES
                .iter()
                .filter(|n| hidden.iter().any(|h| h == *n))
                .map(|n| format!("{HIDDEN_PREFIX}{n}"))
                .collect();
            self.prefs.columns = (!off.is_empty() && off.len() < COLUMN_NAMES.len()).then_some(off);
            self.device_prefs = true;
        }
        if let Some(open) = s.filters_open {
            self.prefs.filters_open = open;
            self.device_prefs = true;
        }
        let keys: Vec<SortKey> = SORT_KEYS.iter().flatten().copied().collect();
        if let Some(key) = super::named(&keys, s.sort.as_deref()) {
            self.sort.0 = key;
        }
        if let Some(d) = s.sort_descending {
            self.sort.1 = d;
        }
        if let Some(all) = s.all_devices {
            self.all_devices = all;
        }
        if let Some(split) = s.split.filter(|x| x.is_finite()) {
            self.split = split.clamp(MIN_SPLIT, MAX_SPLIT);
        }
        if let Some(tab) = super::named(
            &super::inspector::InspectTab::ALL,
            s.inspector_tab.as_deref(),
        ) {
            self.inspector.tab = tab;
        }
        if let Some(side) = super::named(
            &[Side::Request, Side::Response],
            s.inspector_side.as_deref(),
        ) {
            self.inspector.pick_side(side);
        }
        if let Some(by) = s.findings_by_category {
            self.findings_view.set_by_category(by);
        }
        if let Some(on) = s.auto_scroll {
            self.auto_scroll = on;
        }
        if let Some(find) = &s.map_find {
            self.endpoints_view.set_find_text(find);
        }
        if let Some(grouping) = s.map_grouping {
            self.endpoints_view.set_grouping(grouping);
        }
        self.timeline.picked = s
            .timeline_app
            .as_deref()
            .and_then(super::timeline::filter_app)
            .map(str::to_owned);
    }

    /// Whether the Filters panel is open.
    pub fn filters_open(&self) -> bool {
        self.prefs.filters_open
    }

    /// A column or Filters-panel change made here: it becomes the device's
    /// own, and the shared settings' choice (what a device without its own
    /// starts with).
    fn save_prefs(&mut self, out: &mut Vec<Command>) {
        self.device_prefs = true;
        out.push(Command::SetTrafficPrefs(self.prefs.clone()));
    }

    /// "Reset this device's view": the columns and the Filters panel follow
    /// the shared settings again, and the window forgets the device's kept
    /// choices (see [`TrafficView::take_reset_view`]).
    pub fn reset_device_view(&mut self) {
        self.device_prefs = false;
        self.prefs = self.prefs_in.clone().unwrap_or_default();
        self.reset_view = true;
    }

    /// Whether "Reset this device's view" was clicked since last asked.
    pub fn take_reset_view(&mut self) -> bool {
        std::mem::take(&mut self.reset_view)
    }

    /// The columns that are on (indices into [`columns`], in order). The
    /// settings name the hidden ones (`no` + name); an older list of the
    /// columns that were on hides only the [`LEGACY_COLUMNS`] it leaves
    /// out. A column added since shows either way; nothing known is every
    /// column.
    pub fn columns_on(&self) -> Vec<usize> {
        let all = || (0..COLUMN_NAMES.len()).collect::<Vec<usize>>();
        let Some(names) = &self.prefs.columns else {
            return all();
        };
        let hidden: Vec<&str> = names
            .iter()
            .filter_map(|n| n.strip_prefix(HIDDEN_PREFIX))
            .filter(|n| COLUMN_NAMES.contains(n))
            .collect();
        let on: Vec<usize> = if !hidden.is_empty() {
            (0..COLUMN_NAMES.len())
                .filter(|&i| !hidden.contains(&COLUMN_NAMES[i]))
                .collect()
        } else if names.iter().any(|n| LEGACY_COLUMNS.contains(&n.as_str())) {
            (0..COLUMN_NAMES.len())
                .filter(|&i| {
                    let name = COLUMN_NAMES[i];
                    !LEGACY_COLUMNS.contains(&name) || names.iter().any(|n| n == name)
                })
                .collect()
        } else {
            Vec::new()
        };
        if on.is_empty() { all() } else { on }
    }

    /// Turns column `col` on or off; the last column on stays on.
    pub fn set_column(&mut self, col: usize, on: bool, out: &mut Vec<Command>) {
        let mut cols = self.columns_on();
        if col >= COLUMN_NAMES.len() || cols.contains(&col) == on || (!on && cols.len() == 1) {
            return;
        }
        if on {
            cols.push(col);
            cols.sort_unstable();
        } else {
            cols.retain(|&c| c != col);
        }
        let hidden: Vec<String> = (0..COLUMN_NAMES.len())
            .filter(|i| !cols.contains(i))
            .map(|i| format!("{HIDDEN_PREFIX}{}", COLUMN_NAMES[i]))
            .collect();
        self.prefs.columns = (!hidden.is_empty()).then_some(hidden);
        self.save_prefs(out);
    }

    /// Every column on again.
    pub fn reset_columns(&mut self, out: &mut Vec<Command>) {
        self.prefs.columns = None;
        self.save_prefs(out);
    }

    fn column_action(&mut self, action: Option<ColAction>, out: &mut Vec<Command>) {
        match action {
            Some(ColAction::Set(col, on)) => self.set_column(col, on, out),
            Some(ColAction::Reset) => self.reset_columns(out),
            Some(ColAction::ResetDevice) => self.reset_device_view(),
            None => {}
        }
    }

    /// The devices of the rows, plain, sorted, at most [`MAX_APPS`].
    fn device_choices(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .rows
            .iter()
            .map(|r| sanitize_line(&truncate(&r.device, 120), false))
            .collect();
        set.into_iter().take(MAX_APPS).collect()
    }

    /// The Filters and tools section under the query: closed by default
    /// (remembered), its title counting the filter's tokens. The Filters
    /// grid's controls edit the query and read their state back from it;
    /// under them the quick filters, the columns, the exports, the proxy
    /// tools and the notes about app names and host services.
    fn filters_panel(
        &mut self,
        ui: &mut Ui,
        id: &str,
        kind: DeviceKind,
        read_only: bool,
        out: &mut Vec<Command>,
    ) {
        let title = filters_title(filt::active_count(&self.query_text));
        let before = self.query_text.clone();
        let mut q = before.clone();
        let response = egui::CollapsingHeader::new(RichText::new(title).strong())
            .id_salt(("traffic-filters", id))
            .open(Some(self.filters_open()))
            .show(ui, |ui| {
                self.filter_controls(ui, id, kind, &mut q, read_only, out);
                self.section_notes(ui, kind);
            });
        if response.header_response.clicked() {
            self.prefs.filters_open = !self.prefs.filters_open;
            self.save_prefs(out);
        }
        if q != before {
            let q = self.connect_auto.follow(&before, &q);
            self.set_query(&q);
        }
    }

    /// The neutral notes at the end of the Filters and tools section: how
    /// app names are known and what host services are blocked. A warning
    /// (host services not blocked) stays above the table instead.
    fn section_notes(&self, ui: &mut Ui, kind: DeviceKind) {
        let color = crate::theme::palette_of(ui).muted;
        ui.add(Label::new(RichText::new(app_names_note(kind)).color(color)).wrap());
        if let Some(state) = &self.isolation
            && !matches!(state, HostIsolation::Unavailable(_))
        {
            ui.add(Label::new(RichText::new(isolation_line(state)).color(color)).wrap());
        }
    }

    /// The Filters and tools grid. `q` is the query being edited.
    fn filter_controls(
        &mut self,
        ui: &mut Ui,
        id: &str,
        kind: DeviceKind,
        q: &mut String,
        read_only: bool,
        out: &mut Vec<Command>,
    ) {
        let f = filt::read(q);
        egui::Grid::new(("traffic-filters-grid", id))
            .num_columns(2)
            .spacing(vec2(12.0, 6.0))
            .show(ui, |ui| {
                ui.label("Methods");
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        for (label, value) in filt::METHODS {
                            let mut on = !f.methods_off.contains(&value);
                            let response = ui.checkbox(&mut on, label);
                            let response = match value {
                                "other" => response.on_hover_text("Any other method"),
                                "connect" => response.on_hover_text(filt::CONNECT_HOVER),
                                _ => response,
                            };
                            if response.changed() {
                                *q = filt::set_method(q, value, on);
                            }
                        }
                    });
                    filter_note(ui, filt::METHODS_NOTE);
                    if f.methods_off.contains(&"connect") {
                        filter_note(ui, filt::CONNECT_OFF_NOTE);
                    }
                    let conflicts: Vec<String> = filt::connect_conflicts(q)
                        .iter()
                        .map(|t| sanitize_line(&truncate(t, 60), false))
                        .collect();
                    if !conflicts.is_empty() {
                        filter_note(ui, &filt::conflict_note(&conflicts));
                    }
                    typed_line(ui, q, filt::Row::Methods);
                });
                ui.end_row();

                ui.label("Kind");
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add(Button::selectable(f.kinds.is_empty(), "All"))
                            .on_hover_text("Every kind of file")
                            .clicked()
                        {
                            *q = filt::clear_key(q, "kind");
                        }
                        for (label, values) in filt::KIND_CHIPS {
                            let on = filt::kind_chip_on(&f, values);
                            if ui.add(Button::selectable(on, label)).clicked() {
                                *q = filt::set_kind_chip(q, values, !on);
                            }
                        }
                    });
                    filter_note(ui, filt::KIND_NOTE);
                    typed_line(ui, q, filt::Row::Kind);
                });
                ui.end_row();

                ui.label("Status");
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        for (label, value) in filt::STATUSES {
                            let mut on = !f.status_off.contains(&value);
                            if ui.checkbox(&mut on, label).changed() {
                                *q = filt::set_status(q, value, on);
                            }
                        }
                        let mut errors = f.errors;
                        if ui
                            .checkbox(&mut errors, "Errors only")
                            .on_hover_text("Flows that failed in the proxy or upstream")
                            .changed()
                        {
                            *q = filt::set_is(q, "error", errors);
                        }
                        let mut rejected = f.tls_rejected;
                        if ui
                            .checkbox(&mut rejected, "TLS rejected")
                            .on_hover_text("Connections whose app refused the proxy's certificate")
                            .changed()
                        {
                            *q = filt::set_is(q, "tls-rejected", rejected);
                        }
                    });
                    filter_note(ui, filt::STATUS_NOTE);
                    typed_line(ui, q, filt::Row::Status);
                });
                ui.end_row();

                for (label, key, shown, hint) in [
                    ("Host", "host", &f.host, "Text in the host"),
                    ("Path", "path", &f.path, "Text in the path"),
                    (
                        "Body contains",
                        "body",
                        &f.body,
                        "Text in a request or response body",
                    ),
                ] {
                    ui.label(label);
                    self.text_field(ui, id, key, shown, hint, q);
                    ui.end_row();
                }

                ui.label("App");
                // The picker edits the query itself; the panel's copy
                // follows.
                let before_app = self.query_text.clone();
                self.app_filter(ui, id, kind);
                if self.query_text != before_app {
                    *q = self.query_text.clone();
                }
                ui.end_row();

                // Shown while a device: token is in effect too, so it can
                // always be cleared here.
                if self.all_devices || !f.device.is_empty() {
                    ui.label("Device");
                    let devices = self.device_choices();
                    let name = sanitize_line(&truncate(&f.device, 60), false);
                    let shown = match (f.device.is_empty(), f.device_exact) {
                        (true, _) => "Any device".to_string(),
                        (false, true) => name,
                        (false, false) => format!("contains {name}"),
                    };
                    egui::ComboBox::from_id_salt(("traffic-device", id))
                        .selected_text(shown)
                        .width(180.0)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(f.device.is_empty(), "Any device")
                                .clicked()
                            {
                                *q = filt::set_device(q, "");
                            }
                            for d in &devices {
                                let on = f.device_exact && f.device.eq_ignore_ascii_case(d);
                                if ui.selectable_label(on, d.as_str()).clicked() {
                                    *q = filt::set_device(q, d);
                                }
                            }
                        });
                    ui.end_row();
                }

                for (label, key, bounds, unit_at) in [
                    ("Response size", "size", &f.size, 0usize),
                    ("Request size", "reqsize", &f.reqsize, 2),
                ] {
                    ui.label(label);
                    ui.horizontal_wrapped(|ui| {
                        for (n, end) in [End::Min, End::Max].into_iter().enumerate() {
                            if n == 1 {
                                ui.label("to");
                            }
                            self.size_field(ui, id, key, end, bounds[n].as_ref(), unit_at + n, q);
                        }
                    });
                    ui.end_row();
                }

                ui.label("Duration");
                ui.horizontal_wrapped(|ui| {
                    for (n, end) in [End::Min, End::Max].into_iter().enumerate() {
                        if n == 1 {
                            ui.label("to");
                        }
                        let mut text = f.duration[n].clone().unwrap_or_default();
                        let hint = if end == End::Min { "min" } else { "max" };
                        let edited = ui
                            .add(
                                TextEdit::singleline(&mut text)
                                    .id_salt(("traffic-duration", id, n))
                                    .hint_text(hint)
                                    .char_limit(12)
                                    .desired_width(64.0),
                            )
                            .changed();
                        if edited {
                            let digits: String =
                                text.chars().filter(char::is_ascii_digit).collect();
                            *q = filt::set_duration(q, end, &digits);
                        }
                    }
                    ui.label("ms");
                });
                ui.end_row();

                ui.label("Protocol");
                ui.horizontal_wrapped(|ui| {
                    choice_combo(
                        ui,
                        ("traffic-proto", id),
                        &filt::PROTOCOLS,
                        f.proto.as_deref(),
                        "proto",
                        q,
                    );
                    ui.label("Scheme");
                    choice_combo(
                        ui,
                        ("traffic-scheme", id),
                        &filt::SCHEMES,
                        f.scheme.as_deref(),
                        "scheme",
                        q,
                    );
                });
                ui.end_row();

                ui.label("");
                let at_default = filt::is_default(q);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(!at_default, Button::new("Reset filters"))
                        .on_hover_text("Back to the filter a new tab starts with")
                        .on_disabled_hover_text("Nothing is filtered")
                        .clicked()
                    {
                        *q = filt::DEFAULT_QUERY.to_string();
                        self.editing = None;
                    }
                    filter_note(
                        ui,
                        if at_default {
                            filt::RESET_IDLE_NOTE
                        } else {
                            filt::RESET_NOTE
                        },
                    );
                });
                ui.end_row();

                ui.label("Quick");
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| self.quick_row(ui, read_only, q));
                    filter_note(ui, &filt::quick_note(!filt::can_clear(q)));
                });
                ui.end_row();

                ui.label("Columns");
                let on = self.columns_on();
                let mut col_action = None;
                ui.menu_button("Columns", |ui| {
                    col_action = columns_menu(ui, &on);
                })
                .response
                .on_hover_text("Choose the table's columns (or right-click a column title)");
                self.column_action(col_action, out);
                ui.end_row();

                ui.label("Export");
                let shown = self.shown(id);
                self.export_buttons(ui, &shown);
                ui.end_row();

                ui.label("Proxy");
                ui.horizontal_wrapped(|ui| self.proxy_tools(ui, id, kind, out));
                ui.end_row();
            });
    }

    /// The quick filters (Errors, TLS rejected), Clear filter, the device
    /// scope and Clear flows (which asks first). `q` is the query being
    /// edited.
    fn quick_row(&mut self, ui: &mut Ui, read_only: bool, q: &mut String) {
        // The same filters as the Status row's boxes, read the same way.
        let f = filt::read(q);
        for (label, value, on, hover) in [
            (
                "Errors",
                "error",
                f.errors,
                "Flows that failed in the proxy or upstream",
            ),
            (
                "TLS rejected",
                "tls-rejected",
                f.tls_rejected,
                "Connections whose app refused the proxy's certificate",
            ),
        ] {
            if ui
                .add(Button::selectable(on, label))
                .on_hover_text(hover)
                .clicked()
            {
                *q = filt::toggle_is(q, value);
            }
        }
        let clear = ui
            .add_enabled(filt::can_clear(q), Button::new(CLEAR_FILTER))
            .on_hover_text("Clear the filter")
            .on_disabled_hover_text("Clear the filter (nothing is filtered)");
        if clear.clicked() {
            // Back to the default (CONNECT stays as the default has it).
            *q = filt::DEFAULT_QUERY.to_string();
            self.editing = None;
        }
        let mut all = self.all_devices;
        if ui
            .checkbox(&mut all, "All devices")
            .on_hover_text("Show the traffic of every device, not only this one")
            .changed()
        {
            self.set_all_devices(all);
        }
        let available = clear_availability(read_only, self.rows.is_empty());
        if widgets::action_button(ui, CLEAR_FLOWS, available) {
            self.confirm_clear = true;
        }
    }

    /// A Filters search box for `key:`, kept as typed while it has the
    /// keyboard.
    fn text_field(
        &mut self,
        ui: &mut Ui,
        id: &str,
        key: &'static str,
        shown: &str,
        hint: &str,
        q: &mut String,
    ) {
        let mut text = match &self.editing {
            Some((k, t)) if *k == key => t.clone(),
            _ => sanitize_line(&truncate(shown, 200), false),
        };
        let response = ui.add(
            TextEdit::singleline(&mut text)
                .id_salt(("traffic-field", id, key))
                .hint_text(hint)
                .char_limit(200)
                .desired_width(240.0),
        );
        if response.changed() {
            *q = if key == "body" {
                // Only its own token: a second `body:` typed stays.
                filt::set_body(q, text.trim())
            } else {
                filt::set_text(q, key, text.trim())
            };
            self.editing = Some((key, text));
        } else if response.lost_focus() && matches!(&self.editing, Some((k, _)) if *k == key) {
            self.editing = None;
        }
    }

    /// One end of a size range: a whole number and its unit.
    #[allow(clippy::too_many_arguments)]
    fn size_field(
        &mut self,
        ui: &mut Ui,
        id: &str,
        key: &str,
        end: End,
        bound: Option<&filt::Bound>,
        unit_at: usize,
        q: &mut String,
    ) {
        let mut b = bound.cloned().unwrap_or(filt::Bound {
            number: String::new(),
            unit: self.units[unit_at],
        });
        let hint = if end == End::Min { "min" } else { "max" };
        let edited = ui
            .add(
                TextEdit::singleline(&mut b.number)
                    .id_salt(("traffic-size", id, key, unit_at))
                    .hint_text(hint)
                    .char_limit(12)
                    .desired_width(64.0),
            )
            .changed();
        let mut unit = b.unit;
        egui::ComboBox::from_id_salt(("traffic-unit", id, key, unit_at))
            .selected_text(unit.label())
            .width(56.0)
            .show_ui(ui, |ui| {
                for u in Unit::ALL {
                    ui.selectable_value(&mut unit, u, u.label());
                }
            });
        if edited || unit != b.unit {
            b.number.retain(|c| c.is_ascii_digit());
            b.unit = unit;
            self.units[unit_at] = unit;
            *q = filt::set_size(q, key, end, Some(&b));
        }
    }

    /// The TLS rejections view's Show flows: its query in Flows. CONNECT
    /// is checked there for TLS rejected, so turning that off unchecks it.
    fn show_tls_flows(&mut self, query: &str) {
        self.set_query(query);
        self.connect_auto = filt::ConnectAuto::installed(query);
        self.set_mode(TrafficMode::Flows);
    }

    /// The filter field was typed in.
    fn type_query(&mut self, text: &str) {
        let before = self.query_text.clone();
        self.connect_auto.typed(&before, text);
        self.set_query(text);
    }

    pub fn set_query(&mut self, text: &str) {
        if text == self.query_text {
            return;
        }
        let (query, errors) = FlowQuery::parse(text);
        self.query_text = text.to_string();
        self.query = query;
        self.query_gen += 1;
        self.errors = errors;
    }

    /// The findings of Low severity and above in the scope the Findings
    /// view shows (this device or every device, narrowed by the Flows
    /// filter); counted again only when the findings, the rows, the scope
    /// or the filter changed.
    pub fn findings_badge(&mut self, device: &str) -> BadgeCount {
        let Some(snap) = self.current_findings().cloned() else {
            return BadgeCount::default();
        };
        let key = (
            snap.epoch,
            snap.version,
            self.version,
            self.all_devices,
            device.to_owned(),
            self.query_gen,
            self.filter_data(),
        );
        if let Some((k, count)) = &self.badge
            && *k == key
        {
            return *count;
        }
        let count = BadgeCount::of(
            &snap,
            self.rows
                .iter()
                .filter(|r| (self.all_devices || r.device == device) && self.passes(r)),
        );
        self.badge = Some((key, count));
        count
    }

    /// The Flows filter for an export of `device`'s flows (or every
    /// device's): its text and the flows that pass it, `None` when no
    /// filter is on. Remembers "N of M" for the answer.
    fn export_filter(&mut self, device: Option<&str>) -> Option<(String, Vec<FlowId>)> {
        if !self.filter_on() {
            self.export_counts = None;
            return None;
        }
        let in_scope = |r: &&FlowSummary| device.is_none_or(|d| r.device == d);
        let total = self.rows.iter().filter(in_scope).count();
        let ids: Vec<FlowId> = self
            .rows
            .iter()
            .filter(in_scope)
            .filter(|r| self.passes(r))
            .map(|r| r.id)
            .collect();
        self.export_counts = Some((ids.len(), total));
        Some((self.query_text.clone(), ids))
    }

    /// `line` (an export was saved), with "Saved N of M flows (filtered)"
    /// when it went through the Flows filter.
    fn saved_filtered(&mut self, line: String) -> String {
        match self.export_counts.take() {
            Some((n, m)) => format!("{line}. Saved {n} of {m} flows (filtered)"),
            None => line,
        }
    }

    /// Whether the Flows filter narrows anything (it isn't the default).
    fn filter_on(&self) -> bool {
        filt::active_count(&self.query_text) > 0
    }

    /// What the filter matches on besides the query: the body search's
    /// sequence (0 without one) and the findings' (0 when the query names
    /// none). Kept apart, never added: a sum could match another state.
    fn filter_data(&self) -> (u64, u64) {
        let search = if self.search_asked.is_some() {
            self.search_seq
        } else {
            0
        };
        let findings = if self.query.names_findings() {
            self.findings_seq
        } else {
            0
        };
        (search, findings)
    }

    /// The Flows filter as a cache key: the query generation and
    /// [`Self::filter_data`], as one hash of the three kept apart.
    fn filter_key(&self) -> u64 {
        key_hash((self.query_gen, self.filter_data()))
    }

    /// Whether row `r` passes the Flows filter (the device scope aside),
    /// as the table decides it.
    fn passes(&self, r: &FlowSummary) -> bool {
        let facts = TableFacts {
            search: self.current_search(),
            findings: self.current_tags(),
            tech: self.current_findings().map(|s| &s.tech),
        };
        self.query.matches_with(r, &facts)
    }

    /// Asks the core to search for the query's content tokens when they
    /// changed (or to stop when there are none any more).
    pub fn sync_search(&mut self, id: &str, out: &mut Vec<Command>) {
        let tokens = content_tokens(&self.query_text);
        let wanted = (!tokens.is_empty()).then_some(tokens);
        // Another store shown is searched again: ids name other flows
        // there, and a stopped search would never start over by itself.
        let same_store = wanted.is_none() || self.search_epoch == self.store_epoch;
        if wanted == self.search_asked && same_store {
            return;
        }
        let window = id.to_string();
        out.push(Command::Proxy(match &wanted {
            Some(query) => ProxyCommand::Search {
                window,
                query: query.clone(),
            },
            None => ProxyCommand::StopSearch { window },
        }));
        self.search_asked = wanted;
        self.search_epoch = self.store_epoch;
        self.search = None;
        self.search_seq += 1;
    }

    /// The core's search for this window as pulled (`None`: it has none).
    pub fn set_search(&mut self, snap: Option<SearchSnapshot>) {
        self.search = snap;
        self.search_seq += 1;
    }

    /// Whether the search is to be pulled again (once per change).
    pub fn take_search_stale(&mut self) -> bool {
        std::mem::take(&mut self.search_stale)
    }

    /// The core's findings, pulled after `Event::FindingsChanged`; used
    /// only while their epoch is the store shown's.
    pub fn set_findings(&mut self, snap: Arc<FindingsSnapshot>) {
        self.finding_tags = snap.tags();
        self.findings = Some(snap);
        self.findings_seq += 1;
    }

    /// The core's findings, when they are of the store the tab shows.
    pub fn findings_snapshot(&self) -> Option<Arc<FindingsSnapshot>> {
        self.findings
            .as_ref()
            .filter(|s| self.source_epoch() == Some(s.epoch))
            .cloned()
    }

    /// Whether the findings are to be pulled again (once per change).
    pub fn take_findings_stale(&mut self) -> bool {
        std::mem::take(&mut self.findings_stale)
    }

    /// The findings, when they are of the store shown.
    fn current_findings(&self) -> Option<&Arc<FindingsSnapshot>> {
        self.findings
            .as_ref()
            .filter(|s| self.pulled && s.epoch == self.store_epoch)
    }

    /// The kinds of each flow, when the findings are of the store shown.
    fn current_tags(&self) -> Option<&HashMap<FlowId, Vec<FindingTag>>> {
        self.current_findings().map(|_| &self.finding_tags)
    }

    /// The filter text (tests).
    #[cfg(test)]
    pub fn query_text(&self) -> &str {
        &self.query_text
    }

    /// The search results for the query shown, if the core has them.
    /// Only for the query asked and the store shown: flow ids name other
    /// flows in another store.
    fn current_search(&self) -> Option<&SearchSnapshot> {
        let asked = self.search_asked.as_ref()?;
        self.search
            .as_ref()
            .filter(|s| s.query == *asked && s.store_epoch == self.store_epoch)
    }

    /// The query's first problem, shown under the field.
    pub fn query_error_line(&self) -> Option<String> {
        let first = self.errors.first()?;
        let more = self.errors.len() - 1;
        Some(format!(
            "{}: {}{}",
            sanitize_line(&truncate(&first.token, TOKEN_SHOWN), false),
            first.reason,
            if more > 0 {
                format!(" (and {more} more)")
            } else {
                String::new()
            }
        ))
    }

    /// Turns the `is:` filter `token` (`is:error`) on, or off when it is
    /// on (as the quick filters do).
    #[cfg(test)]
    fn toggle_token(&mut self, token: &str) {
        let value = token.strip_prefix("is:").expect("an is: token");
        let before = self.query_text.clone();
        let text = filt::toggle_is(&before, value);
        let text = self.connect_auto.follow(&before, &text);
        self.set_query(&text);
    }

    /// A column title was clicked: sort by it (again: the other way).
    pub fn click_sort(&mut self, key: SortKey) {
        self.sort = if self.sort.0 == key {
            (key, !self.sort.1)
        } else {
            (key, false)
        };
    }

    /// Every device's traffic, or only this one's. Back to this one's, a
    /// `device:` filter (the Device dropdown's) goes: it could only hide
    /// this device's rows.
    pub fn set_all_devices(&mut self, all: bool) {
        self.all_devices = all;
        if !all {
            let text = filt::set_device(&self.query_text, "");
            self.set_query(&text);
        }
    }

    /// Where the newest flow is with the sort in use.
    fn follow_end(&self) -> FollowEnd {
        match self.sort {
            (SortKey::Time, false) => FollowEnd::Bottom,
            (SortKey::Time, true) => FollowEnd::Top,
            _ => FollowEnd::InPlace,
        }
    }

    /// Whether Auto scroll moves the table in this pass to `end`: flows
    /// arrived since the last pass and the box is checked.
    #[cfg(test)]
    fn auto_scrolls(&self, end: FollowEnd) -> bool {
        self.new_rows && self.auto_scroll && self.follow_end() == end
    }

    /// Whether the table scrolls to the bottom in this pass (the newest at
    /// the bottom: Time ascending).
    #[cfg(test)]
    pub fn scroll_to_end(&self) -> bool {
        self.auto_scrolls(FollowEnd::Bottom)
    }

    /// Whether the table scrolls to the top in this pass (the newest at the
    /// top: Time descending).
    #[cfg(test)]
    pub fn scroll_to_top(&self) -> bool {
        self.auto_scrolls(FollowEnd::Top)
    }

    /// The newest flow among the rows shown: its row (in `shown`) and id.
    fn newest_of(&self, shown: &[usize]) -> Option<(usize, FlowId)> {
        shown
            .iter()
            .enumerate()
            .filter_map(|(row, &i)| self.rows.get(i).map(|r| (row, r.id)))
            .max_by_key(|&(_, id)| id)
    }

    /// The row (in `shown`) Auto scroll brings into view in this pass: the
    /// last with Time ascending, the first with Time descending, the newest
    /// flow's with another sort. Only when flows arrived and the rows shown
    /// have a newer newest flow than the last pass showed.
    fn scroll_row(&self, shown: &[usize]) -> Option<usize> {
        if !(self.new_rows && self.auto_scroll) {
            return None;
        }
        let (row, id) = self.newest_of(shown)?;
        if self.newest_shown == Some(id) {
            return None;
        }
        Some(match self.follow_end() {
            FollowEnd::Bottom => shown.len() - 1,
            FollowEnd::Top => 0,
            FollowEnd::InPlace => row,
        })
    }

    /// The table showed the new rows.
    pub fn drawn(&mut self) {
        self.new_rows = false;
    }

    /// Puts the chosen flows into the list's selection for `visible`.
    fn restore_nav(&mut self, visible: &[usize]) {
        if self.selected.is_empty() && self.focus.is_none() && self.anchor.is_none() {
            self.nav.restore(BTreeSet::new(), None, None);
            return;
        }
        let mut pos: HashMap<FlowId, usize> = HashMap::new();
        for (p, &i) in visible.iter().enumerate() {
            let id = self.rows[i].id;
            if self.selected.contains(&id) || Some(id) == self.focus || Some(id) == self.anchor {
                pos.insert(id, p);
            }
        }
        let selection = self
            .selected
            .iter()
            .filter_map(|id| pos.get(id).copied())
            .collect();
        let at = |id: Option<FlowId>| id.and_then(|id| pos.get(&id).copied());
        self.nav.restore(selection, at(self.focus), at(self.anchor));
    }

    /// Takes the list's selection back as flows.
    fn take_nav(&mut self, visible: &[usize]) {
        let id = |p: usize| visible.get(p).map(|&i| self.rows[i].id);
        let mut selected: BTreeSet<FlowId> =
            self.nav.selection().iter().filter_map(|&p| id(p)).collect();
        let focus = self.nav.selected.and_then(id);
        if selected.is_empty()
            && let Some(f) = focus
        {
            selected.insert(f);
        }
        self.selected = selected;
        self.focus = focus;
        self.anchor = self.nav.anchor().and_then(id);
    }

    /// Row `row` of `visible` was clicked with `mods`.
    pub fn click_row(&mut self, visible: &[usize], row: usize, mods: Modifiers) {
        self.restore_nav(visible);
        self.nav.click(row, mods);
        self.take_nav(visible);
    }

    /// The flows chosen.
    #[cfg(test)]
    pub fn selected_ids(&self) -> &BTreeSet<FlowId> {
        &self.selected
    }

    /// The flows the tab shows and their store's epoch.
    pub fn set_source(&mut self, store: Arc<FlowStore>, epoch: u64) {
        self.source = Some((store, epoch));
    }

    /// The store the tab shows and its epoch (`None` before the first).
    pub fn source(&self) -> Option<(&Arc<FlowStore>, u64)> {
        self.source.as_ref().map(|(store, epoch)| (store, *epoch))
    }

    /// The epoch of the store the tab shows (`None` before the first).
    pub fn source_epoch(&self) -> Option<u64> {
        self.source.as_ref().map(|(_, epoch)| *epoch)
    }

    /// The core answered a proxy switch (or the proxy changed).
    pub fn set_proxy(&mut self, status: ProxyStatus) {
        if !status.on {
            // Remove HSTS goes off with the proxy.
            self.hsts_on = false;
        }
        self.proxy = status;
        self.pending = false;
    }

    /// A proxy switch is about to be sent: false (send nothing) while one
    /// is under way or the device doesn't run.
    pub fn begin_switch(&mut self) -> bool {
        let ok = proxy_availability(self.running, self.pending).is_ok();
        self.pending |= ok;
        ok
    }

    /// The proxy switch (tab or toolbar) was used: sends the command unless
    /// one is under way or the device doesn't run.
    pub fn toggle_proxy(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.begin_switch() {
            out.push(proxy_command(id, !self.proxy.on));
        }
    }

    /// The device stopped: its proxy is off.
    pub fn device_stopped(&mut self) {
        self.pending = false;
        self.proxy.on = false;
        self.proxy.port = None;
        self.proxy.quic_blocked = None;
        self.hsts_on = false;
        self.nav.release();
        self.confirm_clear = false;
        self.cert.device_stopped();
        self.intercept.device_stopped();
        self.held.clear();
        self.list_stale = false;
    }

    /// What the Certificate section needs to know about the device.
    fn cert_facts(&self, kind: DeviceKind) -> DeviceFacts {
        DeviceFacts {
            kind,
            api: self.api,
            running: self.running,
            proxy_on: self.proxy.on,
        }
    }

    /// Shows a workspace capture's summary in the Raw capture section
    /// (opened, in the flow list).
    pub fn show_capture_summary(&mut self, path: std::path::PathBuf, out: &mut Vec<Command>) {
        self.capture.summarize_workspace_capture(path, out);
        self.capture_open = true;
    }

    /// A core event about the traffic or the captures (each window gets
    /// every one; `device` is this window's device).
    pub fn on_event(&mut self, device: &str, event: &Event) {
        self.answer(event);
        match event {
            Event::SessionLoaded { file, .. } => {
                self.session = Some(sanitize_line(&truncate(file, 120), false));
            }
            Event::BodyDecoded { id, side } => self.inspector.decoded(*id, *side),
            Event::ProxyState { error: Some(e), .. } if e.title == DECODE_FAILED => {
                self.inspector.decode_failed(error_line(e))
            }
            Event::RemoveHsts {
                device: d,
                on,
                error,
            } if d == device => {
                self.hsts_on = *on;
                self.hsts_error = error.as_ref().map(error_line);
            }
            Event::ChromeHsts { device: d, result } if d == device => {
                self.cert.chrome_hsts(result.clone());
            }
            Event::SearchProgress { window } if window == device => self.search_stale = true,
            Event::FindingsChanged => self.findings_stale = true,
            Event::InterceptState { .. }
            | Event::InterceptChanged { .. }
            | Event::InterceptRefused { .. }
            | Event::InterceptSettings(_) => self.intercept.on_event(device, event),
            Event::RulesState { .. } | Event::RuleTest { .. } => self.rules.on_event(event),
            Event::RepeaterResult { .. }
            | Event::IntruderProgress { .. }
            | Event::IntruderFileCounted { .. } => self.repeater.on_event(device, event),
            Event::Captures { .. }
            | Event::CaptureRecorder { .. }
            | Event::CaptureSummary { .. }
            | Event::CaptureFailed { .. } => {
                self.capture.on_event(device, event);
            }
            _ => {}
        }
    }

    /// The apps of the rows (inferred), plain, sorted, at most
    /// [`MAX_APPS`]; `unknown` is not among them.
    pub fn app_choices(&self) -> Vec<String> {
        let set: BTreeSet<String> = self
            .rows
            .iter()
            .filter_map(|r| r.package.as_deref())
            .filter(|p| *p != "unknown")
            .map(|p| sanitize_line(&truncate(p, 200), false))
            .collect();
        set.into_iter().take(MAX_APPS).collect()
    }

    /// An app was picked in the app filter (`None`: All apps).
    pub fn pick_app(&mut self, package: Option<&str>) {
        let text = set_package_query(&self.query_text, package);
        self.set_query(&text);
    }

    /// What the app filter shows for the query as it is.
    pub fn app_shown(&self) -> String {
        let plain = |p: &str| sanitize_line(&truncate(p, 60), false);
        match package_in_query(&self.query_text) {
            Some(p) => match p.strip_prefix('=') {
                Some(name) => format!("{} (inferred)", plain(name)),
                // Typed without `=`: text in the name.
                None => format!("contains {} (inferred)", plain(&p)),
            },
            None => ALL_APPS.to_string(),
        }
    }

    /// The table's share of the room.
    #[cfg(test)]
    pub fn split(&self) -> f32 {
        self.split
    }

    /// The handle between table and inspector moved by `dy` in a room
    /// `room` high.
    pub fn drag_split(&mut self, dy: f32, room: f32) {
        if room > 0.0 {
            self.split = (self.split + dy / room).clamp(MIN_SPLIT, MAX_SPLIT);
        }
    }

    /// The app filter: a combo of the apps seen.
    fn app_filter(&mut self, ui: &mut Ui, id: &str, kind: DeviceKind) {
        let available = app_filter_availability(kind);
        let apps = self.app_choices();
        let current = package_in_query(&self.query_text);
        let mut picked: Option<Option<String>> = None;
        // A bounded row: in the Filters grid an unbounded scope would take
        // the whole height and centre the picker in it.
        ui.horizontal(|ui| {
            let response = ui
                .add_enabled_ui(available.is_ok(), |ui| {
                    egui::ComboBox::from_id_salt(("traffic-app", id))
                        .selected_text(self.app_shown())
                        .width(180.0)
                        .show_ui(ui, |ui| {
                            // All apps, unknown, then the apps seen.
                            let values = std::iter::once(None)
                                .chain(std::iter::once(Some("unknown")))
                                .chain(apps.iter().map(|a| Some(a.as_str())));
                            for (label, value) in app_labels(&apps).iter().zip(values) {
                                let on = match (current.as_deref(), value) {
                                    (None, None) => true,
                                    (Some(c), Some(v)) => c.strip_prefix('=') == Some(v),
                                    _ => false,
                                };
                                if ui.selectable_label(on, label.as_str()).clicked() {
                                    picked = Some(value.map(str::to_string));
                                }
                            }
                        })
                })
                .response;
            match available {
                Ok(()) => {
                    response.on_hover_text(
                        "Show one app's flows (adds package: to the filter); app names are a best guess",
                    );
                    filter_note(ui, APP_PICKER_NOTE);
                }
                Err(why) => {
                    response.on_disabled_hover_text(why);
                    // The reason shows without hover too.
                    let color = crate::theme::palette_of(ui).muted;
                    ui.label(RichText::new(why).color(color).small());
                }
            }
        });
        if let Some(choice) = picked {
            self.pick_app(choice.as_deref());
        }
    }

    /// The store shown.
    fn store(&self) -> Option<Arc<FlowStore>> {
        self.source.as_ref().map(|(s, _)| Arc::clone(s))
    }

    fn say(&mut self, ok: bool, text: impl Into<String>) {
        self.action = Some((ok, text.into()));
    }

    /// What the last export, copy or session action said: `(ok, text)`.
    #[cfg(test)]
    pub fn action_line(&self) -> Option<(bool, String)> {
        self.action.clone()
    }

    /// The credentials dialog shown, if any.
    #[cfg(test)]
    pub fn cred_dialog(&self) -> Option<&CredDialog> {
        self.dialog.as_ref()
    }

    /// The text handed to the clipboard last (tests).
    #[cfg(test)]
    pub fn take_copy(&mut self) -> Option<String> {
        self.copied.take().or_else(|| self.copy.take())
    }

    /// The picker asked for (tests; the tab hands it to the window).
    #[cfg(test)]
    pub fn take_pick(&mut self) -> Option<Pick> {
        self.pick.take()
    }

    /// Copy URL: the flow's URL as recorded; refused when it holds control
    /// characters (they would act in a terminal) or invisible format
    /// characters (two URLs must not look alike on the clipboard).
    pub fn copy_url(&mut self, id: FlowId) {
        let Ok(i) = self.rows.binary_search_by_key(&id, |r| r.id) else {
            self.say(false, GONE);
            return;
        };
        let url = self.rows[i].url();
        if url.chars().any(char::is_control) {
            self.say(
                false,
                "The URL contains control characters, so it can't be copied safely",
            );
            return;
        }
        if url.chars().any(aemu_core::is_invisible_format) {
            self.say(
                false,
                "The URL contains invisible characters that change how it reads, so it can't be copied safely",
            );
            return;
        }
        self.copy = Some(url);
        self.say(true, "URL copied");
    }

    /// Copy as cURL (bash/zsh): copied at once when nothing needs hiding;
    /// with credentials the dialog asks first. A request curl can't take
    /// safely is refused with the reason.
    pub fn copy_curl(&mut self, id: FlowId) {
        let Some(store) = self.store() else {
            return;
        };
        let Some(d) = store.detail(id) else {
            self.say(false, GONE);
            return;
        };
        let body = store.body(id, Side::Request, BodyForm::Raw, 0, MAX_CURL_BODY + 1);
        self.copy_curl_of(&d, body.as_deref());
    }

    /// Copy as cURL of request `d` with body `body` (asks first when
    /// Redact would change it).
    fn copy_curl_of(&mut self, d: &aemu_core::FlowDetail, body: Option<&[u8]>) {
        let made = |mode| to_curl_checked(d, body, mode, &has_secret);
        let (keep, redacted) = match (made(CredentialMode::Keep), made(CredentialMode::Redact)) {
            (Ok(k), Ok(r)) => (k, r),
            (Err(why), _) | (_, Err(why)) => {
                self.say(false, why);
                return;
            }
        };
        if keep == redacted {
            self.copy = Some(keep);
            self.say(true, "Copied as cURL");
        } else {
            self.dialog = Some(CredDialog {
                found: true,
                unchecked: false,
                action: CredAction::Curl { keep, redacted },
            });
        }
    }

    /// Export HAR… of `ids`: first checks them for credentials on a worker
    /// thread (it may read many bodies); `wake` repaints when it is done.
    /// The export names the store checked (its epoch): the core refuses it
    /// when another store is shown, or this one was cleared, by then.
    pub fn export_har(&mut self, ids: Vec<FlowId>, wake: Option<egui::Context>) {
        let Some(store) = self.store() else {
            return;
        };
        if ids.is_empty() || self.checking.is_some() {
            return;
        }
        self.action = None;
        self.dialog = None;
        let epoch = store.version().0;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let check = flows_credential_check(&store, &ids, &has_secret);
            let _ = tx.send((ids, epoch, check));
            if let Some(ctx) = wake {
                ctx.request_repaint();
            }
        });
        self.checking = Some(rx);
    }

    /// Export selected as HAR…: the selected flows, oldest first.
    pub fn export_selected(&mut self, wake: Option<egui::Context>) {
        let ids: Vec<FlowId> = self.selected.iter().copied().collect();
        self.export_har(ids, wake);
    }

    /// A finished credentials check: the picker, or the dialog first.
    /// None found is not a choice to include: the core checks again when
    /// it writes.
    fn checked(&mut self, ids: Vec<FlowId>, epoch: u64, check: CredentialCheck) {
        if check.any() {
            self.dialog = Some(CredDialog {
                found: check.found,
                unchecked: check.unchecked,
                action: CredAction::Har { ids, epoch },
            });
        } else {
            self.pick = Some(Pick::SaveHar {
                ids,
                credentials: HarCredentials::NoneFound,
                epoch,
            });
        }
    }

    /// Takes a finished credentials check.
    fn poll_checks(&mut self) {
        let Some(rx) = &self.checking else {
            return;
        };
        match rx.try_recv() {
            Ok((ids, epoch, check)) => {
                self.checking = None;
                self.checked(ids, epoch, check);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.checking = None;
                self.say(false, "Couldn't check the flows for credentials");
            }
        }
    }

    /// Waits for the credentials check (tests).
    #[cfg(test)]
    pub fn wait_checks(&mut self) {
        if let Some(rx) = self.checking.take()
            && let Ok((ids, epoch, check)) = rx.recv()
        {
            self.checked(ids, epoch, check);
        }
    }

    /// The user answered the credentials dialog.
    pub fn answer_dialog(&mut self, choice: CredChoice) {
        let Some(d) = self.dialog.take() else {
            return;
        };
        match (d.action, choice) {
            (_, CredChoice::Cancel) => {}
            (CredAction::Curl { redacted, .. }, CredChoice::WithoutCredentials) => {
                self.copy = Some(redacted);
                self.say(true, "Copied as cURL without credentials");
            }
            (CredAction::Curl { keep, .. }, CredChoice::Include) => {
                self.copy = Some(keep);
                self.say(true, "Copied as cURL, with credentials");
            }
            (CredAction::Har { ids, epoch }, CredChoice::WithoutCredentials) => {
                self.pick = Some(Pick::SaveHar {
                    ids,
                    credentials: HarCredentials::Redact,
                    epoch,
                });
            }
            (CredAction::Har { ids, epoch }, CredChoice::Include) => {
                self.pick = Some(Pick::SaveHar {
                    ids,
                    credentials: HarCredentials::Include,
                    epoch,
                });
            }
        }
    }

    /// A picker of this tab ended: `chosen` (a file was picked) and why it
    /// was refused, if it was. A picked file's answer is awaited.
    pub fn after_pick(&mut self, pick: &Pick, chosen: bool, refused: Option<&str>) {
        let awaiting = match pick {
            Pick::SaveHar { .. } => Awaiting::Har,
            Pick::SaveSession { .. } => Awaiting::SaveSession,
            Pick::OpenSession => Awaiting::OpenSession,
            Pick::SaveFindings { .. } => Awaiting::Findings,
            Pick::SaveEndpoints { .. } => Awaiting::Endpoints,
            _ => return,
        };
        self.awaiting = None;
        self.action = None;
        if let Some(why) = refused {
            self.say(false, why);
        } else if chosen {
            self.awaiting = Some(awaiting);
        }
    }

    /// An export's or session action's answer, for the control that
    /// started it.
    fn answer(&mut self, event: &Event) {
        let Some(awaiting) = self.awaiting else {
            return;
        };
        match (awaiting, event) {
            (Awaiting::Har, Event::Saved { what, path }) if what == SAVED_HAR => {
                self.say(true, saved_line(what, path));
            }
            (Awaiting::Har, Event::Saved { what, path }) if what == SAVED_HAR_LEFT_OUT => {
                let line = format!("{}. {CREDENTIALS_LEFT_OUT}", saved_line(SAVED_HAR, path));
                self.say(true, line);
            }
            (Awaiting::SaveSession, Event::Saved { what, path }) if what == SAVED_SESSION => {
                self.say(true, saved_line(what, path));
            }
            (Awaiting::Har, Event::ProxyState { error: Some(e), .. })
                if e.title == HAR_EXPORT_FAILED =>
            {
                self.say(false, error_line(e))
            }
            (Awaiting::SaveSession, Event::Error(e)) if e.title == SESSION_SAVE_FAILED => {
                self.say(false, error_line(e));
            }
            (Awaiting::OpenSession, Event::Error(e)) if e.title == SESSION_OPEN_FAILED => {
                self.say(false, error_line(e));
            }
            (Awaiting::OpenSession, Event::SessionLoaded { .. }) => self.action = None,
            (Awaiting::Findings, Event::Saved { what, path }) if what == SAVED_FINDINGS => {
                let line = self.saved_filtered(saved_line(what, path));
                self.say(true, line);
            }
            (Awaiting::Findings, Event::Error(e)) if e.title == FINDINGS_SAVE_FAILED => {
                self.say(false, error_line(e));
            }
            (Awaiting::Endpoints, Event::Saved { what, path }) if what == SAVED_ENDPOINTS => {
                let line = self.saved_filtered(saved_line(what, path));
                self.say(true, line);
            }
            (Awaiting::Endpoints, Event::Error(e)) if e.title == ENDPOINTS_SAVE_FAILED => {
                self.say(false, error_line(e));
            }
            _ => return,
        }
        self.awaiting = None;
    }

    /// The tab. A picker it asks for goes into `pick`.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        kind: DeviceKind,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        self.poll_checks();
        let source = self.source.clone();
        let (read_only, dropped) = match &source {
            Some((store, epoch)) => {
                self.pull(store, *epoch);
                (store.read_only(), store.dropped())
            }
            None => (false, 0),
        };
        self.sync_search(id, out);
        if !read_only {
            self.session = None;
        }
        self.strip(ui, id);
        if self.mode == TrafficMode::Intercept {
            self.intercept_drawn = Some(Instant::now());
            self.switches(ui, id, kind, true, out);
            self.dialog_ui(ui);
            self.intercept.running = self.running;
            self.intercept.proxy_on = self.proxy.on;
            self.intercept.ui(ui, id, &self.held, out);
            // Checked after the view, so a row picked this pass gets its
            // body at once: the main window's pass pulls them.
            if self.list_stale || self.intercept.body_wanted() {
                ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
            }
            self.hand_off(ui, pick);
            return;
        }
        if self.mode == TrafficMode::Repeater {
            self.dialog_ui(ui);
            if let Some((ok, text)) = &self.action {
                let p = crate::theme::palette_of(ui);
                let color = if *ok { p.muted } else { p.bad_text };
                ui.add(Label::new(RichText::new(text.as_str()).color(color)).wrap());
            }
            self.repeater.ui(ui, id, out);
            // The Repeater's request itself, never a flow id: the store
            // shown may be a saved session with the same ids.
            match self.repeater.take_curl() {
                Some(Ok((d, body))) => self.copy_curl_of(&d, body.as_deref()),
                Some(Err(why)) => self.say(false, &why),
                None => {}
            }
            if let Some(view) = self.repeater.take_compare() {
                self.open_compare(view, TrafficMode::Repeater);
            }
            if let Some(p) = self.repeater.take_pick() {
                self.pick = Some(p);
            }
            self.hand_off(ui, pick);
            return;
        }
        if self.mode == TrafficMode::Compare {
            let back = self
                .compare
                .as_mut()
                .is_none_or(|c| c.ui(ui) == Some(CompareAction::Back));
            if back {
                self.close_compare();
            }
            self.hand_off(ui, pick);
            return;
        }
        if self.mode == TrafficMode::Findings {
            if read_only {
                self.session_banner(ui, out);
            }
            self.filter_banner(ui, id, out);
            self.findings_ui(ui, id);
            self.hand_off(ui, pick);
            return;
        }
        if self.mode == TrafficMode::Map {
            if read_only {
                self.session_banner(ui, out);
            }
            self.filter_banner(ui, id, out);
            self.endpoints_ui(ui, id);
            self.hand_off(ui, pick);
            return;
        }
        if self.mode == TrafficMode::Timeline {
            if read_only {
                self.session_banner(ui, out);
            }
            self.filter_banner(ui, id, out);
            self.timeline_ui(ui, id);
            self.hand_off(ui, pick);
            return;
        }
        if self.mode == TrafficMode::TlsRejections {
            if read_only {
                self.session_banner(ui, out);
            }
            self.tls_ui(ui, id, kind, read_only, out);
            self.hand_off(ui, pick);
            return;
        }
        if read_only {
            self.session_banner(ui, out);
        }
        self.switches(ui, id, kind, false, out);
        let facts = self.cert_facts(kind);
        let cert_was_open = self.cert.open;
        self.cert.warning_line(ui, id, facts, out);
        if self.cert.open && !cert_was_open {
            // Opened by itself: one section open at a time.
            self.capture_open = false;
            self.rules.open = false;
        }
        // The rule editor is checked and tried once its changes settle.
        if self.rules.tick(Instant::now(), self.focus, out) {
            ui.ctx().request_repaint_after(rules::DEBOUNCE);
        }
        self.filter_bar(ui, id, kind, read_only, out);
        let shown = self.shown(id);
        self.said_line(ui);
        self.dialog_ui(ui);
        // Only the columns that are on; a narrow panel leaves out some of
        // those.
        let all = columns();
        let on = self.columns_on();
        let cols: Vec<Col<'static>> = on.iter().map(|&i| all[i]).collect();
        let fit = table::fit(ui, &cols);
        let mut count = format!("{} of {} flows", shown.len(), self.rows.len());
        if self.all_devices {
            // The scope switch sits in Filters and tools, maybe shut.
            count.push_str(" · all devices");
        }
        let count = if dropped > 0 {
            format!("{count} · {dropped} oldest dropped")
        } else {
            count
        };
        let sort_full = SORT_KEYS
            .iter()
            .position(|k| *k == Some(self.sort.0))
            .unwrap_or(0);
        let sort_col = on.iter().position(|&i| i == sort_full);
        let hint = match sort_col {
            Some(c) => table::hidden_sort_hint(&cols, &fit.visible, c),
            None => Some(format!("Sorted by {}", all[sort_full].title)),
        };
        let count = match hint {
            Some(hint) => format!("{count} · {hint}"),
            None => count,
        };
        // The count stays in sight with the section shut.
        muted(ui, count);
        ui.add_space(2.0);
        // The footer (Certificate, Raw capture, Match & Replace) is laid out first, from
        // the bottom, so both its headers always show; the table and the
        // inspector get what is left.
        let full = ui.available_rect_before_wrap();
        let opened = [self.cert.open, self.capture_open, self.rules.open];
        let want = opened.iter().position(|&o| o).map(|i| self.footer_want[i]);
        let target = footer_split(full.height(), want).body;
        // An opened section grows into place.
        let ctx = ui.ctx().clone();
        let grown = opened
            .iter()
            .enumerate()
            .map(|(i, &o)| {
                ctx.animate_bool_with_time(Id::unique(("traffic-footer", id, i)), o, 0.12)
            })
            .zip(opened)
            .find_map(|(t, o)| o.then_some(t))
            .unwrap_or(0.0);
        let body = target * grown;
        let room = main_height(full.height(), body);
        let main_rect = egui::Rect::from_min_size(full.min, vec2(full.width(), room));
        let footer_rect = egui::Rect::from_min_max(
            egui::pos2(full.min.x, full.max.y - FOOTER_HEADERS - body),
            full.max,
        );
        let clip = main_rect.intersect(ui.clip_rect());
        ui.scope_builder(egui::UiBuilder::new().max_rect(main_rect), |ui| {
        ui.set_clip_rect(clip);
        // The inspector takes the lower part, under a handle that moves
        // the split.
        let inspecting = !self.rows.is_empty() && source.is_some();
        let handle = 8.0;
        let table_height = if inspecting {
            ((room - handle) * self.split).max(60.0)
        } else {
            room
        };
        if self.rows.is_empty() || shown.is_empty() {
            ui.allocate_ui(vec2(ui.available_width(), table_height), |ui| {
                list_background(ui, ui.available_height());
                muted(
                    ui,
                    if self.rows.is_empty() {
                        if self.proxy.on {
                            "Waiting for traffic…"
                        } else {
                            "No traffic yet. Turn the proxy on to record this device's HTTP and HTTPS traffic."
                        }
                    } else {
                        "No flows match the filter."
                    },
                );
                ui.allocate_space(ui.available_size());
            });
        } else {
            let view = TableView {
                cols: &cols,
                map: &on,
                fit: &fit,
                sort_col,
            };
            self.table(ui, id, &shown, &view, table_height, out);
        }
        if let Some((store, epoch)) = &source {
            if let Some(f) = self.focus
                && let Ok(i) = self.rows.binary_search_by_key(&f, |r| r.id)
            {
                self.inspector.row_seq(self.rows[i].seq);
            }
            self.inspector.sync(store, *epoch, self.focus);
            if inspecting {
                let (rect, drag) =
                    ui.allocate_exact_size(vec2(ui.available_width(), handle), egui::Sense::drag());
                let drag = drag.on_hover_cursor(egui::CursorIcon::ResizeVertical);
                let p = crate::theme::palette_of(ui);
                let color = if drag.hovered() || drag.dragged() {
                    p.accent
                } else {
                    p.border
                };
                ui.painter().line_segment(
                    [rect.left_center(), rect.right_center()],
                    egui::Stroke::new(if drag.dragged() { 2.0 } else { 1.0 }, color),
                );
                if drag.dragged() {
                    self.drag_split(drag.drag_delta().y, room - handle);
                }
                let height = (room - handle - table_height).max(60.0);
                let (api, trusted) = (self.api, self.system_trusted);
                self.inspector.auto_forward_secs = self.intercept.settings().auto_forward_secs;
                self.inspector.findings = self
                    .focus
                    .and_then(|f| self.current_findings()?.by_flow.get(&f).cloned())
                    .unwrap_or_default();
                self.inspector.technologies = self
                    .focus
                    .and_then(|f| self.current_findings()?.tech.get(&f).cloned())
                    .unwrap_or_default();
                ui.allocate_ui(vec2(ui.available_width(), height), |ui| {
                    if self.focus.is_none() {
                        muted(ui, SELECT_A_REQUEST);
                    } else {
                        self.inspector
                            .ui(ui, id, store, api, trusted, &self.rows, out);
                    }
                    ui.allocate_space(ui.available_size());
                });
            }
        }
        });
        if let Some(flow) = self.inspector.take_send_to_repeater() {
            self.send_to_repeater(flow);
        }
        if let Some(flow) = self.inspector.take_select_flow() {
            self.show_flow(id, flow);
        }
        if let Some(text) = self.inspector.take_copy_text() {
            self.copy = Some(text);
        }
        let mut footer = ui.new_child(egui::UiBuilder::new().max_rect(footer_rect));
        self.footer(&mut footer, id, facts, kind, body, out);
        ui.advance_cursor_after_rect(full);
        self.hand_off(ui, pick);
    }

    /// Hands the clipboard text and a picker asked for to egui and the
    /// window, at the end of a pass.
    fn hand_off(&mut self, ui: &Ui, pick: &mut Option<Pick>) {
        if let Some(text) = self.copy.take() {
            ui.ctx().copy_text(text.clone());
            #[cfg(test)]
            {
                self.copied = Some(text);
            }
            #[cfg(not(test))]
            drop(text);
        }
        if let Some(p) = self.pick.take() {
            *pick = Some(p);
        }
    }

    /// The Findings view: the findings of the store shown, this device's
    /// flows or every device's; a click on an app shows its flows.
    fn findings_ui(&mut self, ui: &mut Ui, id: &str) {
        if let Some((ok, text)) = &self.action {
            let p = crate::theme::palette_of(ui);
            let color = if *ok { p.muted } else { p.bad_text };
            ui.add(Label::new(RichText::new(text.as_str()).color(color)).wrap());
        }
        let device = (!self.all_devices).then_some(id);
        let empty = FindingsSnapshot::default();
        let snap = self.current_findings().cloned();
        let snap_ref = snap.as_deref().unwrap_or(&empty);
        // Only the flows that pass the Flows filter.
        let filter_key = self.filter_key();
        let mut view = std::mem::take(&mut self.findings_view);
        let (groups, with) = view.groups(
            snap_ref,
            &self.rows,
            self.version,
            device,
            (filter_key, &|r| self.passes(r)),
        );
        self.findings_view = view;
        let mut every = self.all_devices;
        let action = self.findings_view.ui(
            ui,
            id,
            &groups,
            with,
            snap.as_ref().map_or(0, |s| s.pending),
            &mut every,
        );
        if every != self.all_devices {
            self.set_all_devices(every);
        }
        match action {
            Some(FindingsAction::Filter(query)) => {
                self.set_query(&query);
                self.set_mode(TrafficMode::Flows);
            }
            Some(FindingsAction::SaveReport) => {
                if let Some(s) = &snap {
                    self.action = None;
                    let filter = self.export_filter(device);
                    self.pick = Some(Pick::SaveFindings {
                        epoch: s.epoch,
                        device: device.map(str::to_owned),
                        filter,
                    });
                }
            }
            None => {}
        }
    }

    /// The Map view: the endpoints of the store shown, this device's flows
    /// or every device's, that pass the Flows filter. Built at most once a
    /// second (another scope or filter at once).
    fn endpoints_ui(&mut self, ui: &mut Ui, id: &str) {
        if let Some((ok, text)) = &self.action {
            let p = crate::theme::palette_of(ui);
            let color = if *ok { p.muted } else { p.bad_text };
            ui.add(Label::new(RichText::new(text.as_str()).color(color)).wrap());
        }
        let device = (!self.all_devices).then_some(id);
        let snap = self.current_findings().cloned();
        let now = Instant::now();
        let data = key_hash((self.version, self.findings_seq, self.filter_data()));
        let scope = (id.to_owned(), self.all_devices, self.query_gen);
        let mut view = std::mem::take(&mut self.endpoints_view);
        let (map, stale) = view.map(now, scope, data, |grouping| {
            aemu_core::build_map_where(
                &self.rows,
                grouping,
                &|r| device.is_none_or(|d| r.device == d) && self.passes(r),
                &|flow| {
                    snap.as_ref()
                        .and_then(|s| s.by_flow.get(&flow))
                        .map_or(0, Vec::len)
                },
            )
        });
        self.endpoints_view = view;
        if stale {
            ui.ctx()
                .request_repaint_after(self.endpoints_view.wait(now));
        }
        if snap.is_none() {
            muted(ui, "Findings counts unavailable");
        }
        let mut every = self.all_devices;
        let action = self.endpoints_view.ui(ui, id, &map, &mut every);
        if every != self.all_devices {
            self.set_all_devices(every);
        }
        match action {
            Some(EndpointsAction::Filter(query)) => {
                self.set_query(&query);
                self.set_mode(TrafficMode::Flows);
            }
            Some(EndpointsAction::Copy(text)) => {
                self.copy = Some(text);
                self.say(true, "Endpoint list copied");
            }
            Some(EndpointsAction::SaveMarkdown) => {
                self.action = None;
                let filter = self.export_filter(device);
                self.pick = Some(Pick::SaveEndpoints {
                    epoch: self.store_epoch,
                    device: device.map(str::to_owned),
                    grouping: map.grouping,
                    filter,
                });
            }
            None => {}
        }
    }

    /// The Timeline view: one app's flows on this device that pass the
    /// Flows filter, and its app events from Logcat (never filtered). Built
    /// at most once a second (another app or filter at once).
    fn timeline_ui(&mut self, ui: &mut Ui, id: &str) {
        let now = Instant::now();
        let wall = aemu_core::OffsetDateTime::now_utc();
        let data = key_hash((self.version, self.filter_data()));
        let mut view = std::mem::take(&mut self.timeline);
        let wait = view.refresh(
            now,
            wall,
            id,
            &self.rows,
            data,
            (self.query_gen, &|r| self.passes(r)),
        );
        self.timeline = view;
        if let Some(wait) = wait {
            ui.ctx().request_repaint_after(wait);
        }
        match self.timeline.ui(ui) {
            Some(TimelineAction::ShowFlow(flow)) => self.show_flow(id, flow),
            Some(other) => self.timeline_request = Some(other),
            None => {}
        }
    }

    /// The workspace's suppressions, for the Findings and TLS rejections
    /// views (M7 F10).
    pub fn set_suppress(&mut self, cx: &super::assessment::SuppressCtx) {
        self.findings_view.suppress = cx.clone();
        self.tls.suppress = cx.clone();
    }

    /// What the views' "Not an issue…" controls asked for.
    pub fn take_suppress_actions(&mut self) -> Vec<super::assessment::SuppressAction> {
        let mut out = self.findings_view.take_actions();
        out.extend(self.tls.take_actions());
        out
    }

    /// Device `id`'s flows in the traffic shown (M7 F10's report).
    fn device_rows<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a FlowSummary> {
        self.rows.iter().filter(move |r| r.device == id)
    }

    /// Device `id`'s findings (one item per flow and kind; technologies are
    /// not findings) and TLS rejections in the traffic shown, as report
    /// items (at most `MAX_REPORT_ITEMS`).
    pub fn report_items(&self, id: &str, kind: DeviceKind) -> Vec<aemu_core::ReportItem> {
        let mut items = Vec::new();
        if let Some(snap) = self.current_findings() {
            for r in self.device_rows(id) {
                let Some(list) = snap.by_flow.get(&r.id) else {
                    continue;
                };
                for k in aemu_core::FindingKind::ALL {
                    if k != aemu_core::FindingKind::Technology && list.iter().any(|f| f.kind == k) {
                        items.push(aemu_core::ReportItem::finding(k, &r.host, &r.path));
                    }
                }
                if items.len() >= aemu_core::MAX_REPORT_ITEMS {
                    break;
                }
            }
        }
        items.extend(self.tls.report_items(&self.report_tls(id, kind)));
        items.truncate(aemu_core::MAX_REPORT_ITEMS);
        items
    }

    /// The TLS rejections of device `id` as the report reads them (every
    /// device's flows shown, never the Flows filter).
    fn report_tls<'a>(&'a self, id: &'a str, kind: DeviceKind) -> TlsContext<'a> {
        TlsContext {
            id,
            kind,
            live: self.running,
            api: self.api,
            cert: self.cert.status.as_ref().map(|s| &s.status),
            rows: &self.rows,
            version: self.version,
            store_epoch: self.store_epoch,
            all_devices: false,
        }
    }

    /// Asks for the app facts every TLS rejection group of device `id`
    /// needs before its report (M7 F10).
    pub fn ask_report_facts(&mut self, id: &str, kind: DeviceKind, out: &mut Vec<Command>) {
        let cx = TlsContext {
            id,
            kind,
            live: self.running,
            api: self.api,
            cert: self.cert.status.as_ref().map(|s| &s.status),
            rows: &self.rows,
            version: self.version,
            store_epoch: self.store_epoch,
            all_devices: false,
        };
        self.tls.ask_report_facts(&cx, out);
    }

    /// How many of device `id`'s rejection groups wait for app facts.
    pub fn report_facts_pending(&self, id: &str, kind: DeviceKind) -> usize {
        self.tls.report_facts_pending(&self.report_tls(id, kind))
    }

    /// The first start and the last end of device `id`'s flows shown.
    pub fn report_range(
        &self,
        id: &str,
    ) -> Option<(aemu_core::OffsetDateTime, aemu_core::OffsetDateTime)> {
        let mut range: Option<(aemu_core::OffsetDateTime, aemu_core::OffsetDateTime)> = None;
        for r in self.device_rows(id) {
            let end = r.started
                + std::time::Duration::from_millis(
                    r.duration_ms.unwrap_or(0).min(u64::from(u32::MAX)),
                );
            range = Some(match range {
                Some((a, b)) => (a.min(r.started), b.max(end)),
                None => (r.started, end),
            });
        }
        range
    }

    /// The apps named on device `id`'s flows shown (`unknown` left out).
    pub fn report_apps(&self, id: &str) -> BTreeSet<String> {
        self.device_rows(id)
            .filter_map(|r| r.package.clone())
            .collect()
    }

    /// The TLS rejections view: the rejections of this device (or every
    /// device), grouped by app; not filtered by the Flows filter.
    fn tls_ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        kind: DeviceKind,
        read_only: bool,
        out: &mut Vec<Command>,
    ) {
        let cx = TlsContext {
            id,
            kind,
            live: !read_only && self.running,
            api: self.api,
            cert: self.cert.status.as_ref().map(|s| &s.status),
            rows: &self.rows,
            version: self.version,
            store_epoch: self.store_epoch,
            all_devices: self.all_devices,
        };
        let mut every = self.all_devices;
        let action = self.tls.ui(ui, cx, &mut every, out);
        if every != self.all_devices {
            self.set_all_devices(every);
        }
        match action {
            Some(TlsAction::ShowFlows(query)) => self.show_tls_flows(&query),
            Some(TlsAction::OpenFrida) => self.open_frida = true,
            None => {}
        }
    }

    /// The view strip at the top: Flows · Intercept (with what waits) and
    /// Findings with a badge counting its findings (Low and above).
    fn strip(&mut self, ui: &mut Ui, id: &str) {
        let badge = self.findings_badge(id);
        // Wraps in a narrow panel rather than cutting off the last views.
        ui.horizontal_wrapped(|ui| {
            for m in self.strip_modes() {
                let label = match (m, self.intercept.waiting()) {
                    (TrafficMode::Intercept, n) if n > 0 => format!("{} · {n}", m.label()),
                    _ => m.label().to_string(),
                };
                let selected = self.mode == m;
                let counted = m == TrafficMode::Findings && badge.total() > 0;
                let mut response = ui.add(Button::selectable(selected, label));
                if counted {
                    let name = format!("{}, {}", m.label(), badge.text());
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(egui::Role::Button, true, selected, &name)
                    });
                    response =
                        response.on_hover_text(format!("{}\n{}", m.hover(), badge.breakdown()));
                    // The tab itself is the control; the pill only shows.
                    findings_pill(ui, badge).on_hover_text(badge.breakdown());
                } else {
                    response = response.on_hover_text(m.hover());
                }
                if response.clicked() {
                    self.set_mode(m);
                }
            }
        });
        let p = crate::theme::palette_of(ui);
        let (line, _) =
            ui.allocate_exact_size(vec2(ui.available_width(), 1.0), egui::Sense::hover());
        ui.painter().hline(
            line.x_range(),
            line.center().y,
            egui::Stroke::new(1.0, p.border),
        );
        ui.add_space(2.0);
    }

    /// The banner over Findings, Map and Timeline while the Flows filter is
    /// on: what it is and how many flows pass. A click (or Enter) shows it
    /// in Flows with the Filters panel open; Clear filter clears it and
    /// stays.
    fn filter_banner(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        if !self.filter_on() {
            return;
        }
        let shown = self.shown(id).len();
        let text = filter_banner_text(&self.query_text, shown, self.rows.len());
        let p = crate::theme::palette_of(ui);
        let (mut open, mut clear) = (false, false);
        egui::Frame::new()
            .fill(p.elevated)
            .stroke(egui::Stroke::new(1.0, p.accent))
            .corner_radius(crate::theme::card_radius())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                let height = ui.spacing().interact_size.y.max(24.0);
                let size = vec2(ui.available_width(), height);
                let layout = egui::Layout::right_to_left(egui::Align::Center);
                ui.allocate_ui_with_layout(size, layout, |ui| {
                    clear = ui
                        .button(CLEAR_FILTER)
                        .on_hover_text("Show every flow again in every view")
                        .clicked();
                    ui.add_space(6.0);
                    // The rest of the line is one control: the glyph and
                    // the text.
                    let (rect, _) = ui.allocate_exact_size(
                        vec2(ui.available_width(), height),
                        egui::Sense::hover(),
                    );
                    let response = ui.interact(rect, filter_banner_id(id), egui::Sense::click());
                    response
                        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &text));
                    let painter = ui.painter_at(rect);
                    if response.hovered() || response.has_focus() {
                        painter.rect_filled(rect, crate::theme::control_radius(), p.surface);
                    }
                    focus_ring(ui, rect, response.has_focus());
                    // An info glyph, drawn: a ring with an "i".
                    let c = egui::pos2(rect.left() + 12.0, rect.center().y);
                    let stroke = egui::Stroke::new(1.5, p.accent);
                    painter.circle_stroke(c, 7.0, stroke);
                    painter.circle_filled(c - vec2(0.0, 3.5), 1.2, p.accent);
                    painter.line_segment([c - vec2(0.0, 1.0), c + vec2(0.0, 4.0)], stroke);
                    let left = rect.left() + 26.0;
                    let mut job = egui::text::LayoutJob::simple_singleline(
                        text.clone(),
                        egui::TextStyle::Body.resolve(ui.style()),
                        p.text,
                    );
                    job.wrap = egui::text::TextWrapping::truncate_at_width(
                        (rect.right() - left - 4.0).max(0.0),
                    );
                    let galley = painter.layout_job(job);
                    let y = rect.center().y - galley.size().y / 2.0;
                    painter.galley(egui::pos2(left, y), galley, p.text);
                    open = response.on_hover_text(FILTER_BANNER_HOVER).clicked();
                });
            });
        ui.add_space(4.0);
        if clear {
            self.set_query(filt::DEFAULT_QUERY);
        } else if open {
            self.set_mode(TrafficMode::Flows);
            if !self.prefs.filters_open {
                self.prefs.filters_open = true;
                self.save_prefs(out);
            }
        }
    }

    /// The banner over a saved session: its name, read-only, and the way
    /// back to live traffic.
    fn session_banner(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        let p = crate::theme::palette_of(ui);
        let text = match &self.session {
            Some(file) => format!("Saved session: {file} — read-only"),
            None => "Saved session — read-only".to_string(),
        };
        egui::Frame::new()
            .fill(p.elevated)
            .stroke(egui::Stroke::new(1.0, p.accent))
            .corner_radius(crate::theme::card_radius())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                let size = vec2(ui.available_width(), ui.spacing().interact_size.y);
                let layout = egui::Layout::right_to_left(egui::Align::Center);
                ui.allocate_ui_with_layout(size, layout, |ui| {
                    if ui
                        .button("Close session")
                        .on_hover_text("Close the saved session and show the live traffic again")
                        .clicked()
                    {
                        out.push(Command::Proxy(ProxyCommand::CloseSession));
                    }
                    ui.add(Label::new(RichText::new(text).strong()).truncate());
                });
            });
        ui.add_space(4.0);
    }

    /// Export HAR…, Save session…, Open session… and what the last of them
    /// (or a copy) said.
    fn export_buttons(&mut self, ui: &mut Ui, shown: &[usize]) {
        let busy = self.checking.is_some() || self.awaiting.is_some();
        let gate = |empty: bool, why: &'static str| {
            if busy {
                Err(EXPORT_BUSY)
            } else if empty {
                Err(why)
            } else {
                Ok(())
            }
        };
        ui.horizontal_wrapped(|ui| {
            let available = gate(shown.is_empty(), NOTHING_TO_EXPORT);
            let response = ui.add_enabled(available.is_ok(), Button::new("Export HAR…"));
            match available {
                Ok(()) => {
                    if response
                        .on_hover_text("Save the flows shown (as filtered) as a HAR file")
                        .clicked()
                    {
                        let ids: Vec<FlowId> = shown.iter().map(|&i| self.rows[i].id).collect();
                        self.export_har(ids, Some(ui.ctx().clone()));
                    }
                }
                Err(why) => {
                    response.on_disabled_hover_text(why);
                }
            }
            let available = gate(self.rows.is_empty(), NOTHING_TO_SAVE);
            let response = ui.add_enabled(available.is_ok(), Button::new("Save session…"));
            match available {
                Ok(()) => {
                    if response
                        .on_hover_text(
                            "Save all the traffic shown (every device) as a session file to open later",
                        )
                        .clicked()
                    {
                        self.action = None;
                        if let Some(store) = self.store() {
                            let (device, count) = &self.traces;
                            self.pick = Some(Pick::SaveSession {
                                epoch: store.version().0,
                                traces_of: (self.include_traces && *count > 0)
                                    .then(|| device.clone()),
                            });
                        }
                    }
                }
                Err(why) => {
                    response.on_disabled_hover_text(why);
                }
            }
            if self.traces.1 > 0 {
                ui.checkbox(
                    &mut self.include_traces,
                    format!("Include Frida traces ({})", self.traces.1),
                )
                .on_hover_text(
                    "Saves the Frida traces with the traffic, as recorded (their arguments \
                     may hold secrets)",
                );
            }
            let available = gate(false, "");
            let response = ui.add_enabled(available.is_ok(), Button::new("Open session…"));
            match available {
                Ok(()) => {
                    if response
                        .on_hover_text("Open a saved session (read-only); live traffic keeps recording")
                        .clicked()
                    {
                        self.action = None;
                        self.pick = Some(Pick::OpenSession);
                    }
                }
                Err(why) => {
                    response.on_disabled_hover_text(why);
                }
            }
            if busy {
                ui.spinner();
            }
        });
    }

    /// What the last export, copy or session action said (above the table,
    /// whether the section is open or not).
    fn said_line(&self, ui: &mut Ui) {
        if let Some((ok, text)) = &self.action {
            let p = crate::theme::palette_of(ui);
            let color = if *ok { p.muted } else { p.bad_text };
            ui.add(Label::new(RichText::new(text.as_str()).color(color)).wrap());
        }
    }

    /// The credentials dialog: which case it is, and the choices.
    fn dialog_ui(&mut self, ui: &mut Ui) {
        let Some(d) = &self.dialog else {
            return;
        };
        let p = crate::theme::palette_of(ui);
        let (found, unchecked, without) = (d.found, d.unchecked, d.without_label());
        let mut choice = None;
        egui::Frame::new()
            .fill(p.elevated)
            .stroke(egui::Stroke::new(1.0, p.warn))
            .corner_radius(crate::theme::card_radius())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if found {
                    ui.add(Label::new(CRED_FOUND).wrap());
                }
                if unchecked {
                    ui.add(Label::new(CRED_UNCHECKED).wrap());
                }
                ui.horizontal_wrapped(|ui| {
                    if widgets::primary_button(ui, true, without).clicked() {
                        choice = Some(CredChoice::WithoutCredentials);
                    }
                    if ui
                        .button("Include them")
                        .on_hover_text("Keep the credentials and every body as recorded")
                        .clicked()
                    {
                        choice = Some(CredChoice::Include);
                    }
                    if ui.button("Cancel").clicked() {
                        choice = Some(CredChoice::Cancel);
                    }
                });
            });
        if let Some(c) = choice {
            self.answer_dialog(c);
        }
    }

    /// The proxy and QUIC switches, the line about app names, host
    /// isolation, the proxy's error and its notice.
    /// The proxy switch and its address; with `tools_inline` (the
    /// Intercept view) also Block QUIC, Remove HSTS and the notes, which
    /// Flows keeps in its Filters and tools section. The lines of active
    /// features, warnings and errors always show here.
    fn switches(
        &mut self,
        ui: &mut Ui,
        id: &str,
        kind: DeviceKind,
        tools_inline: bool,
        out: &mut Vec<Command>,
    ) {
        ui.horizontal_wrapped(|ui| {
            let available = proxy_availability(self.running, self.pending);
            let response = ui.add_enabled(
                available.is_ok(),
                Button::selectable(self.proxy.on, "Proxy"),
            );
            match available {
                Ok(()) => {
                    let response = response.on_hover_text(proxy_switch_hover(self.proxy.on, kind));
                    if response.clicked() {
                        self.toggle_proxy(id, out);
                    }
                }
                Err(reason) => {
                    response.on_disabled_hover_text(reason);
                }
            }
            if self.pending {
                ui.spinner();
            } else if let (true, Some(port)) = (self.proxy.on, self.proxy.port) {
                muted(ui, format!("On · 127.0.0.1:{port}"));
            }
            if tools_inline {
                self.proxy_tools(ui, id, kind, out);
            }
        });
        self.switch_lines(ui, kind, tools_inline);
    }

    /// Block QUIC and Remove HSTS, with their reasons when off.
    fn proxy_tools(&mut self, ui: &mut Ui, id: &str, kind: DeviceKind, out: &mut Vec<Command>) {
        {
            let blocked = self.proxy.quic_blocked == Some(true);
            let available = quic_availability(kind, self.running, self.proxy.on, self.pending);
            let response =
                ui.add_enabled(available.is_ok(), Button::selectable(blocked, "Block QUIC"));
            match available {
                Ok(()) => {
                    if response
                        .on_hover_text(
                            "Block UDP 443, so apps use HTTPS (which the proxy sees) instead of QUIC",
                        )
                        .clicked()
                    {
                        out.push(Command::Proxy(ProxyCommand::SetQuicBlock {
                            device: id.to_string(),
                            on: !blocked,
                        }));
                    }
                }
                Err(reason) => {
                    response.on_disabled_hover_text(reason);
                }
            }
            let available = hsts_availability(self.running, self.proxy.on, self.pending);
            let mut on = self.hsts_on && self.proxy.on;
            let response = ui.add_enabled(
                available.is_ok(),
                egui::Checkbox::new(&mut on, REMOVE_HSTS_LABEL),
            );
            match available {
                Ok(()) => {
                    if response.on_hover_text(REMOVE_HSTS_HOVER).changed() {
                        self.hsts_error = None;
                        out.push(Command::Proxy(ProxyCommand::SetStripHsts {
                            device: id.to_string(),
                            on,
                        }));
                    }
                }
                Err(reason) => {
                    response.on_disabled_hover_text(reason);
                }
            }
        }
    }

    /// The redirected apps' line while any is on (M7 F21), a failed one's
    /// reason, and where the connections no redirect could take are: failed
    /// CONNECT rows, which the default filter hides.
    fn redirect_lines(&mut self, ui: &mut Ui) {
        if self.redirects.is_empty() {
            return;
        }
        let p = crate::theme::palette_of(ui);
        let line = redirect_line(&self.redirects);
        ui.add(Label::new(RichText::new(line).color(p.warn_text)).wrap());
        if self.redirects.iter().any(|r| r.failed) {
            let partial = RichText::new(aemu_core::REDIRECT_PARTIAL).color(p.bad_text);
            ui.add(Label::new(partial).wrap());
        }
        super::menu::small_note(ui, super::redirect::NOTE_NO_SNI);
        if ui.link(super::redirect::SHOW_REFUSED).clicked() {
            self.set_query(super::redirect::REFUSED_QUERY);
            self.set_mode(TrafficMode::Flows);
        }
    }

    /// The lines under the switches: active features, warnings, errors;
    /// with `notes` also the neutral notes (else in the section).
    fn switch_lines(&mut self, ui: &mut Ui, kind: DeviceKind, notes: bool) {
        let p = crate::theme::palette_of(ui);
        // An active feature shows a line of its own while on.
        if self.hsts_on && self.proxy.on {
            ui.label(RichText::new(REMOVING_HSTS).color(p.warn_text));
        }
        if self.intercept.on && self.mode == TrafficMode::Flows {
            ui.horizontal(|ui| {
                let line = format!("Intercept is on · {} waiting", self.intercept.waiting());
                ui.label(RichText::new(line).color(p.warn_text));
                ui.label(RichText::new("·").color(p.warn_text));
                if ui
                    .link("Show")
                    .on_hover_text("Show the Intercept view")
                    .clicked()
                {
                    self.set_mode(TrafficMode::Intercept);
                }
            });
        }
        if self.rules.on && self.mode == TrafficMode::Flows {
            ui.horizontal(|ui| {
                ui.label(RichText::new(rules::on_line(self.rules.count)).color(p.warn_text));
                ui.label(RichText::new("·").color(p.warn_text));
                if ui
                    .link("Show rules")
                    .on_hover_text("Open the Match & Replace section")
                    .clicked()
                {
                    self.rules.open = true;
                    self.cert.open = false;
                    self.capture_open = false;
                }
            });
        }
        if let Some(e) = &self.hsts_error {
            ui.add(Label::new(RichText::new(e.as_str()).color(p.bad_text)).wrap());
        }
        self.redirect_lines(ui);
        match &self.isolation {
            // A warning: always in sight.
            Some(state @ HostIsolation::Unavailable(_)) => {
                let line = isolation_line(state);
                ui.add(Label::new(RichText::new(line).color(p.warn_text)).wrap());
                if notes {
                    muted(ui, app_names_note(kind));
                }
            }
            Some(state) if notes => {
                muted(ui, app_names_note(kind));
                muted(ui, isolation_line(state));
            }
            None if notes => muted(ui, app_names_note(kind)),
            _ => {}
        }
        if let Some(e) = &self.proxy.error {
            ui.add(Label::new(RichText::new(e.as_str()).color(p.bad_text)).wrap());
        }
        if let Some(notice) = self.notice.clone() {
            let buttons = widgets::StripButtons {
                dismiss: true,
                ..Default::default()
            };
            if widgets::strip(ui, &notice, &notice, MessageKind::Info, buttons).dismissed {
                self.notice = None;
            }
        }
    }

    /// The filter, its problems, the quick filters, the scope and Clear.
    /// The searching line while the filter has content keys: what the
    /// search is doing, a Stop button while it runs, and how many bodies
    /// couldn't be searched.
    fn search_status(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        if self.search_asked.is_none() {
            return;
        }
        let snap = self.current_search();
        let (line, can_stop) = search_line(snap);
        let unsearchable = snap.and_then(|s| unsearchable_line(s.unsearchable));
        ui.horizontal_wrapped(|ui| {
            muted(ui, line);
            if can_stop
                && ui
                    .button("Stop")
                    .on_hover_text("Stop searching; the matches found so far stay")
                    .clicked()
            {
                out.push(Command::Proxy(ProxyCommand::StopSearch {
                    window: id.to_string(),
                }));
            }
        });
        if let Some(line) = unsearchable {
            ui.add(Label::new(RichText::new(line).small()).wrap());
        }
    }

    /// "Auto scroll", at the right edge above the filter's ⓘ: checked,
    /// each time flows arrive the table scrolls so the newest is in view
    /// (the bottom with Time ascending, the top with Time descending, its
    /// row with another sort), also while the user browses. Scrolling by
    /// hand never turns it off; unchecking does.
    fn follow_toggle(&mut self, ui: &mut Ui) {
        let row = vec2(ui.available_width(), ui.spacing().interact_size.y);
        let layout = egui::Layout::right_to_left(egui::Align::Center);
        ui.allocate_ui_with_layout(row, layout, |ui| {
            let r = ui
                .checkbox(&mut self.auto_scroll, AUTO_SCROLL)
                .on_hover_text(AUTO_SCROLL_HOVER);
            if r.changed() && self.auto_scroll {
                // Checked again: to the newest now.
                self.new_rows = true;
                self.newest_shown = None;
            }
        });
    }

    fn filter_bar(
        &mut self,
        ui: &mut Ui,
        id: &str,
        kind: DeviceKind,
        read_only: bool,
        out: &mut Vec<Command>,
    ) {
        self.follow_toggle(ui);
        ui.horizontal(|ui| {
            let mut text = self.query_text.clone();
            let icon = super::logquery_bar::info_icon_width(ui);
            let edited = ui
                .add(
                    TextEdit::singleline(&mut text)
                        .hint_text(QUERY_HINT)
                        .char_limit(MAX_QUERY_CHARS)
                        .desired_width((ui.available_width() - icon).max(120.0)),
                )
                .changed();
            if edited {
                self.type_query(&text);
            }
            super::logquery_bar::info_icon(ui, &traffic_help_text());
        });
        if let Some(line) = self.query_error_line() {
            let color = crate::theme::palette_of(ui).bad_text;
            ui.label(RichText::new(line).color(color).small());
        }
        self.search_status(ui, id, out);
        self.filters_panel(ui, id, kind, read_only, out);
        if read_only {
            self.confirm_clear = false;
        }
        if self.confirm_clear {
            ui.horizontal_wrapped(|ui| {
                ui.label("Clear the recorded traffic of every device?");
                if ui.button("Clear").clicked() {
                    out.push(Command::Proxy(ProxyCommand::Clear));
                    self.confirm_clear = false;
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_clear = false;
                }
            });
        }
    }

    fn table(
        &mut self,
        ui: &mut Ui,
        id: &str,
        shown: &[usize],
        view: &TableView,
        height: f32,
        out: &mut Vec<Command>,
    ) {
        let TableView {
            cols,
            map,
            fit,
            sort_col,
        } = *view;
        // Column widths are kept per set of columns that are on.
        let mask = map.iter().fold(0u64, |m, &i| m | (1 << i));
        let total = shown.len();
        self.restore_nav(shown);
        let before = (self.nav.selected, self.nav.selection().clone());
        ui.input_mut(|i| self.nav.take_keys(i, total, 12));
        if (self.nav.selected, self.nav.selection().clone()) != before {
            self.take_nav(shown);
        }
        // A keyboard move in this pass wins; Auto scroll waits a pass.
        let defer = self.nav.reveal;
        let spec = Spec {
            id: Id::unique(("traffic-table", id, mask)),
            columns: cols,
            fit,
            sort: sort_col.map(|c| (c, self.sort.1)),
            rows: total,
            keyboard: self.nav.focused,
            scroll_top: false,
            scroll_bottom: false,
            scroll_row: self.scroll_row(shown).filter(|_| !defer),
        };
        let (rows, api, trusted) = (&self.rows, self.api, self.system_trusted);
        // Each flow's findings: marked in the Findings column and
        // explained while the pointer is on the mark.
        let snap = self.current_findings().cloned();
        let findings_of = |id: FlowId| -> &[aemu_core::Finding] {
            snap.as_ref()
                .and_then(|s| s.by_flow.get(&id))
                .map_or(&[], Vec::as_slice)
        };
        let tip_font = egui::TextStyle::Body.resolve(ui.style());
        let (strong, plain_color) = (ui.visuals().strong_text_color(), ui.visuals().text_color());
        let p = crate::theme::palette_of(ui);
        let mut picked: Option<(RowAction, usize)> = None;
        // A saved session's rows aren't this device's live traffic.
        let live = self.source.as_ref().is_none_or(|(s, _)| !s.read_only());
        // Both flows must be rows shown (not hidden by the filter).
        let pair = self.compare_pair().filter(|(a, b)| {
            [a, b]
                .iter()
                .all(|id| shown.iter().any(|&i| rows[i].id == **id))
        });
        let mut menu = |ui: &mut Ui, row: usize| {
            for (action, label) in [
                (RowAction::CopyUrl, "Copy URL"),
                (RowAction::CopyCurl, "Copy as cURL (bash/zsh)"),
                (RowAction::ExportHar, "Export selected as HAR…"),
                (RowAction::PauseLike, "Pause requests like this"),
                (RowAction::SendToRepeater, SEND_TO_REPEATER),
                (RowAction::LogcatAround, LOGCAT_AROUND),
                (RowAction::Compare, COMPARE),
            ] {
                // Compare: on one of exactly two rows chosen.
                if action == RowAction::Compare
                    && !pair.is_some_and(|(a, b)| {
                        shown
                            .get(row)
                            .is_some_and(|&i| rows[i].id == a || rows[i].id == b)
                    })
                {
                    continue;
                }
                if action == RowAction::PauseLike && !live {
                    continue;
                }
                // This device's Logcat only has this device's lines.
                if action == RowAction::LogcatAround
                    && !(live && shown.get(row).is_some_and(|&i| rows[i].device == id))
                {
                    continue;
                }
                if action == RowAction::SendToRepeater
                    && !shown.get(row).is_some_and(|&i| is_http_request(&rows[i]))
                {
                    continue;
                }
                if ui.button(label).clicked() {
                    picked = Some((action, row));
                    ui.close();
                }
            }
        };
        let mut col_action = None;
        let mut header_menu = |ui: &mut Ui| {
            if let Some(a) = columns_menu(ui, map) {
                col_action = Some(a);
            }
        };
        let (cell_marks, hl) = (&mut self.cell_marks, &*self.highlighter);
        let t = ui
            .allocate_ui(vec2(ui.available_width(), height), |ui| {
                table::show_with_menus(
                    ui,
                    &spec,
                    &mut self.nav,
                    |ui, row, col| {
                        let Some(s) = shown.get(row).map(|&i| &rows[i]) else {
                            return;
                        };
                        let Some(&col) = map.get(col) else {
                            return;
                        };
                        let mark = FindingMark::of(findings_of(s.id));
                        let text = cell_text_marked(s, col, api, trusted, mark);
                        if col == FINDINGS_COL {
                            findings_cell(ui, mark, &p);
                            return;
                        }
                        if col == EDITED_COL {
                            edited_cell(ui, EditTag::of(s), &p);
                            return;
                        }
                        // The URL's parts carry the highlight words,
                        // matched once per row version (visible rows only);
                        // the path's own marks (✎ ↻ ⇄) are the app's, never.
                        if (col == HOST_COL || col == PATH_COL) && !hl.is_empty() {
                            let skip = if col == PATH_COL {
                                path_marks(s).len()
                            } else {
                                0
                            };
                            let part = text.get(skip..).unwrap_or_default();
                            let marks = cell_marks.get_or(hl, (s.id, s.seq, col), part);
                            if !marks.is_empty() {
                                let marks = shifted(&marks, skip);
                                let job = marked_text(ui, &text, &marks, hl, false);
                                ui.add(Label::new(job).truncate());
                                return;
                            }
                        }
                        let rich = match col {
                            0 | 12 | 13 | 14 => mono(text),
                            2 if s.package.as_deref().is_none_or(|p| p == "unknown") => {
                                RichText::new(text).color(p.muted)
                            }
                            8 if matches!(s.state, FlowState::Error(_)) => {
                                RichText::new(text).color(p.bad_text)
                            }
                            8 if s.state == FlowState::TlsRejected => {
                                RichText::new(text).color(p.warn_text)
                            }
                            _ => RichText::new(text),
                        };
                        ui.add(Label::new(rich).truncate());
                    },
                    |row, col| {
                        let s = shown.get(row).map(|&i| &rows[i])?;
                        let col = *map.get(col)?;
                        if col == FINDINGS_COL {
                            let list = findings_of(s.id);
                            return (!list.is_empty()).then(|| {
                                findings_tip(list, tip_font.clone(), strong, plain_color).into()
                            });
                        }
                        cell_hover(s, col, api, trusted).map(egui::WidgetText::from)
                    },
                    Some(&mut menu),
                    Some(&mut header_menu),
                )
            })
            .inner;
        if let Some((action, row)) = picked
            && let Some(&i) = shown.get(row)
        {
            let flow = self.rows[i].id;
            match action {
                RowAction::CopyUrl => self.copy_url(flow),
                RowAction::CopyCurl => self.copy_curl(flow),
                RowAction::ExportHar => {
                    // The selection when the row is in it, else the row.
                    if self.selected.contains(&flow) {
                        self.export_selected(Some(ui.ctx().clone()));
                    } else {
                        self.export_har(vec![flow], Some(ui.ctx().clone()));
                    }
                }
                RowAction::PauseLike => {
                    let row = self.rows[i].clone();
                    self.pause_like_this(id, &row, out);
                }
                RowAction::SendToRepeater => self.send_to_repeater(flow),
                RowAction::LogcatAround => self.logcat_around = Some(self.rows[i].clone()),
                RowAction::Compare => {
                    self.compare_selected();
                }
            }
        }
        self.column_action(col_action, out);
        if let Some(i) = t.header_clicked
            && let Some(Some(key)) = map.get(i).and_then(|&i| SORT_KEYS.get(i))
        {
            self.click_sort(*key);
        }
        if let Some((row, mods)) = t.clicked {
            self.click_row(shown, row, mods);
        }
        if !defer {
            self.newest_shown = self.newest_of(shown).map(|(_, id)| id);
            self.drawn();
        }
        focus_ring(ui, t.rect, self.nav.focused);
    }

    /// The footer card at the bottom of the tab: the Certificate, Raw
    /// capture and Match & Replace rows, and under the open one its body, `body` points
    /// tall (it scrolls inside).
    fn footer(
        &mut self,
        ui: &mut Ui,
        id: &str,
        facts: DeviceFacts,
        kind: DeviceKind,
        body: f32,
        out: &mut Vec<Command>,
    ) {
        let p = crate::theme::palette_of(ui);
        let rect = ui.max_rect();
        ui.painter()
            .rect_filled(rect, crate::theme::card_radius(), p.code);
        let spacing = ui.spacing().item_spacing.y;
        let mut ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect.shrink2(vec2(FOOTER_PAD_X, FOOTER_PAD_Y)))
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        let ui = &mut ui;
        // Exact heights: the rows and the line take what the split counted.
        ui.spacing_mut().item_spacing.y = 0.0;
        let title_w = [CERT_TITLE, CAPTURE_TITLE, rules::SECTION_TITLE]
            .iter()
            .map(|t| {
                egui::WidgetText::from(RichText::new(*t).strong())
                    .into_galley(
                        ui,
                        Some(egui::TextWrapMode::Extend),
                        f32::INFINITY,
                        egui::TextStyle::Body,
                    )
                    .size()
                    .x
            })
            .fold(0.0, f32::max);
        let (status, tone) = self.cert.header_status(facts);
        let cert_open = self.cert.open;
        let status = (!cert_open).then(|| (status, super::certs::tone_text(&p, tone)));
        let cert_toggle = footer_row(ui, cert_open, CERT_TITLE, status, title_w);
        if cert_open {
            let cert = &mut self.cert;
            if let Some(h) = footer_body(ui, ("traffic-cert", id), body, spacing, |ui| {
                cert.body(ui, id, facts, out);
            }) {
                self.footer_want[0] = h;
            }
        }
        footer_line(ui, &p);
        let capture_open = self.capture_open;
        let status = (!capture_open).then(|| (CAPTURE_STATUS.to_string(), p.muted));
        let capture_toggle = footer_row(ui, capture_open, CAPTURE_TITLE, status, title_w);
        if capture_open {
            let (capture, running) = (&mut self.capture, self.running);
            if let Some(h) = footer_body(ui, ("traffic-capture", id), body, spacing, |ui| {
                capture.ui(ui, id, running, kind, out);
            }) {
                self.footer_want[1] = h;
            }
        }
        footer_line(ui, &p);
        let rules_open = self.rules.open;
        let status = (!rules_open).then(|| self.rules.status(&p));
        let rules_toggle = footer_row(ui, rules_open, rules::SECTION_TITLE, status, title_w);
        if rules_open {
            let (section, focus) = (&mut self.rules, self.focus);
            if let Some(h) = footer_body(ui, ("traffic-rules", id), body, spacing, |ui| {
                section.body(ui, id, focus, out);
            }) {
                self.footer_want[2] = h;
            }
        }
        // One section open at a time.
        let toggled = [cert_toggle, capture_toggle, rules_toggle];
        if let Some(t) = toggled.iter().position(|&t| t) {
            let was = [cert_open, capture_open, rules_open];
            let open = |i: usize| t == i && !was[i];
            self.cert.open = open(0);
            self.capture_open = open(1);
            self.rules.open = open(2);
        }
    }
}

/// The Certificate row's title.
const CERT_TITLE: &str = "Certificate";
/// The Raw capture row's title and its line while shut.
const CAPTURE_TITLE: &str = "Raw capture";
const CAPTURE_STATUS: &str = "Raw packets in .pcap files, recorded or from boot";
/// The line between two footer rows, with its gaps.
fn footer_line(ui: &mut Ui, p: &crate::theme::Palette) {
    ui.add_space(FOOTER_SEP_GAP);
    let (line, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().hline(
        line.x_range(),
        line.center().y,
        egui::Stroke::new(1.0, p.border),
    );
    ui.add_space(FOOTER_SEP_GAP);
}

/// A footer row's height.
const FOOTER_ROW: f32 = 28.0;
/// The footer card's inner margin.
const FOOTER_PAD_X: f32 = 10.0;
const FOOTER_PAD_Y: f32 = 3.0;
/// The space over and under the line between the rows.
const FOOTER_SEP_GAP: f32 = 3.0;
/// The space between the inspector and the footer.
const FOOTER_GAP: f32 = 6.0;
/// The footer with every section shut: three rows, two lines between.
const FOOTER_HEADERS: f32 =
    3.0 * FOOTER_ROW + 2.0 * (2.0 * FOOTER_SEP_GAP + 1.0) + 2.0 * FOOTER_PAD_Y;
/// The most an open section's body takes.
const FOOTER_BODY_CAP: f32 = 320.0;
/// The least the table and inspector keep while a section is open.
const MIN_MAIN: f32 = 140.0;
/// The chevron's width, and where the titles (and the bodies) start.
const FOOTER_CHEVRON: f32 = 14.0;
const FOOTER_INDENT: f32 = FOOTER_CHEVRON + 8.0;

/// How the tab's height is shared: the table and inspector over the
/// footer, whose open body takes `body`.
#[derive(Debug, Clone, Copy, PartialEq)]
struct FooterSplit {
    main: f32,
    body: f32,
}

/// The room above a footer whose open body takes `body` points.
fn main_height(available: f32, body: f32) -> f32 {
    (available - FOOTER_HEADERS - FOOTER_GAP - body).max(0.0)
}

/// Shares `available` points: both footer headers always fit; an open
/// body wanting `want` points gets that, up to its cap and half the tab,
/// and never at the cost of the table's minimum.
fn footer_split(available: f32, want: Option<f32>) -> FooterSplit {
    let body = want.map_or(0.0, |want| {
        let spare = available - FOOTER_HEADERS - FOOTER_GAP - MIN_MAIN;
        want.min(FOOTER_BODY_CAP)
            .min(available * 0.5)
            .min(spare)
            .max(0.0)
    });
    FooterSplit {
        main: main_height(available, body),
        body,
    }
}

/// One footer row: chevron, bold title in a column `title_w` wide, and
/// while shut the section's status in its colour. The whole row toggles.
fn footer_row(
    ui: &mut Ui,
    open: bool,
    title: &str,
    status: Option<(String, egui::Color32)>,
    title_w: f32,
) -> bool {
    let (rect, row) =
        ui.allocate_exact_size(vec2(ui.available_width(), FOOTER_ROW), egui::Sense::click());
    let row = row.on_hover_cursor(egui::CursorIcon::PointingHand);
    if row.hovered() {
        let p = crate::theme::palette_of(ui);
        ui.painter()
            .rect_filled(rect.expand2(vec2(4.0, -2.0)), 4.0, p.surface);
    }
    let mut ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    ui.spacing_mut().item_spacing.x = 0.0;
    // A selectable status would take the clicks the row is for.
    ui.style_mut().interaction.selectable_labels = false;
    let mut toggle = table::disclosure(&mut ui, open);
    ui.add_space(FOOTER_INDENT - FOOTER_CHEVRON);
    let column = title_w + 16.0;
    ui.allocate_ui_with_layout(
        vec2(column, FOOTER_ROW),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(column);
            toggle |= ui
                .add(Label::new(RichText::new(title).strong()).sense(egui::Sense::click()))
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked();
        },
    );
    if let Some((text, color)) = status {
        ui.add(Label::new(RichText::new(text).color(color)).truncate());
    }
    toggle || row.clicked()
}

/// An open section's body under its row, `height` points tall and
/// scrolling inside, with the tab's item `spacing`; the height its content
/// wanted (None when there was no room to draw it).
fn footer_body(
    ui: &mut Ui,
    salt: (&str, &str),
    height: f32,
    spacing: f32,
    add: impl FnOnce(&mut Ui),
) -> Option<f32> {
    if height < 1.0 {
        return None;
    }
    let (rect, _) =
        ui.allocate_exact_size(vec2(ui.available_width(), height), egui::Sense::hover());
    let mut ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    ui.spacing_mut().item_spacing.y = spacing;
    let margin = egui::Margin {
        left: FOOTER_INDENT as i8,
        right: 4,
        top: 2,
        bottom: 8,
    };
    let shown = egui::ScrollArea::vertical()
        .id_salt(salt)
        .auto_shrink([false, false])
        .max_height(height)
        .show(&mut ui, |ui| {
            egui::Frame::new().inner_margin(margin).show(ui, add);
        });
    Some(shown.content_size.y)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use aemu_core::{
        FindingKind, FlowState, NewFlow, OffsetDateTime, Protocol, ProxyCommand, QUIC_NEEDS_ROOT,
        StoreLimits, Transport,
    };

    #[test]
    fn the_proxy_switch_says_it_installs_the_certificate_on_research_devices() {
        let trusts = crate::toolbar::PROXY_TRUSTS;
        assert!(proxy_switch_hover(false, DeviceKind::Research).contains(trusts));
        assert!(!proxy_switch_hover(false, DeviceKind::PlayStore).contains(trusts));
        assert!(!proxy_switch_hover(true, DeviceKind::Research).contains(trusts));
    }

    fn store(dir: &tempfile::TempDir, max_flows: usize) -> FlowStore {
        FlowStore::new(
            dir.path().join("spill"),
            StoreLimits {
                max_flows,
                ..StoreLimits::default()
            },
        )
    }

    fn begin(s: &FlowStore, device: &str, host: &str, secs: i64) -> FlowId {
        s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).expect("time"),
                device: device.into(),
                conn: 1,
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

    fn hosts(v: &TrafficView, device: &str) -> Vec<String> {
        v.visible(device)
            .iter()
            .map(|&i| v.rows()[i].host.clone())
            .collect()
    }

    /// A URL with a direction override or another invisible character
    /// would read differently on the clipboard: refused like a control.
    #[test]
    fn copy_url_refuses_invisible_characters() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        let plain = begin(&s, "d", "a.test", 1);
        let bidi = begin(&s, "d", "ev\u{202e}il.test", 2);
        let zero = begin(&s, "d", "b\u{200b}.test", 3);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        v.copy_url(plain);
        assert_eq!(v.take_copy().as_deref(), Some("https://a.test/x"));
        for id in [bidi, zero] {
            v.copy_url(id);
            assert_eq!(v.take_copy(), None);
            let (ok, text) = v.action_line().expect("says why");
            assert!(!ok && text.contains("invisible"), "{text}");
        }
    }

    #[test]
    fn pull_is_incremental_and_updates_changed_rows() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        let a = begin(&s, "d", "a.test", 1);
        begin(&s, "d", "b.test", 2);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        assert_eq!(v.rows().len(), 2);
        assert_eq!(v.rows()[0].status, None);
        // A response changes the row in place; a new flow is added.
        s.respond(a, 404, vec![]);
        begin(&s, "d", "c.test", 3);
        let seq = v.next_seq;
        v.pull(&s, 1);
        assert!(v.next_seq > seq, "continues where it was");
        assert_eq!(hosts(&v, "d"), ["a.test", "b.test", "c.test"]);
        assert_eq!(v.rows()[0].status, Some(404));
        // Nothing new: nothing changes.
        let before: Vec<u64> = v.rows().iter().map(|r| r.seq).collect();
        v.pull(&s, 1);
        let after: Vec<u64> = v.rows().iter().map(|r| r.seq).collect();
        assert_eq!(before, after);
    }

    #[test]
    fn pull_prunes_evicted_and_cleared_rows() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 2);
        begin(&s, "d", "a.test", 1);
        begin(&s, "d", "b.test", 2);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        v.click_row(&v.visible("d"), 0, Modifiers::NONE);
        assert_eq!(v.selected_ids().len(), 1);
        // A third flow evicts the first.
        begin(&s, "d", "c.test", 3);
        v.pull(&s, 1);
        assert_eq!(hosts(&v, "d"), ["b.test", "c.test"]);
        assert!(
            v.selected_ids().is_empty(),
            "the evicted row's selection goes"
        );
        // Clear gives the store a new epoch: every row goes.
        s.clear();
        begin(&s, "d", "d.test", 4);
        v.pull(&s, 1);
        assert_eq!(hosts(&v, "d"), ["d.test"]);
    }

    #[test]
    fn store_switch_resets_the_view() {
        let dir = tempfile::tempdir().expect("dir");
        let live = store(&dir, 100);
        begin(&live, "d", "live.test", 1);
        begin(&live, "d", "live2.test", 2);
        let other = tempfile::tempdir().expect("dir");
        let session = store(&other, 100);
        begin(&session, "d", "saved.test", 1);
        let mut v = TrafficView::default();
        v.pull(&live, 1);
        v.click_row(&v.visible("d"), 1, Modifiers::NONE);
        // A session is shown (a new store epoch): only its rows.
        v.pull(&session, 2);
        assert_eq!(hosts(&v, "d"), ["saved.test"]);
        assert!(v.selected_ids().is_empty());
        // Back to live: all of live again, from the start.
        v.pull(&live, 3);
        assert_eq!(hosts(&v, "d"), ["live.test", "live2.test"]);
    }

    fn two_devices() -> (tempfile::TempDir, TrafficView) {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        begin(&s, "a", "one.test", 1);
        begin(&s, "b", "two.test", 2);
        begin(&s, "a", "three.test", 3);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        (dir, v)
    }

    #[test]
    fn default_scope_is_this_device() {
        let (_dir, v) = two_devices();
        assert_eq!(hosts(&v, "a"), ["one.test", "three.test"]);
        assert_eq!(hosts(&v, "b"), ["two.test"]);
    }

    #[test]
    fn all_devices_toggle_shows_every_device() {
        let (_dir, mut v) = two_devices();
        v.set_all_devices(true);
        assert_eq!(hosts(&v, "a"), ["one.test", "two.test", "three.test"]);
        v.set_all_devices(false);
        assert_eq!(hosts(&v, "a"), ["one.test", "three.test"]);
    }

    #[test]
    fn query_filters_rows() {
        let (_dir, mut v) = two_devices();
        v.set_query("host:three");
        assert_eq!(hosts(&v, "a"), ["three.test"]);
        v.set_query("-host:three");
        assert_eq!(hosts(&v, "a"), ["one.test"]);
        v.set_query("");
        assert_eq!(hosts(&v, "a"), ["one.test", "three.test"]);
    }

    fn snapshot(
        query: &str,
        matched: &[FlowId],
        (checked, total, unsearchable): (usize, usize, usize),
        done: bool,
    ) -> SearchSnapshot {
        SearchSnapshot {
            query: query.into(),
            generation: 1,
            matched: Arc::new(matched.iter().copied().collect()),
            checked,
            total,
            unsearchable,
            done,
            store_epoch: 1,
        }
    }

    /// The same snapshot, computed over the store of `epoch`.
    fn over(epoch: u64, s: SearchSnapshot) -> SearchSnapshot {
        SearchSnapshot {
            store_epoch: epoch,
            ..s
        }
    }

    /// A live store and a session store whose flows have the same ids.
    fn live_and_session(dir: &tempfile::TempDir) -> (FlowStore, FlowStore, [FlowId; 2]) {
        let live = store(dir, 100);
        let a = begin(&live, "d", "one.test", 1);
        let b = begin(&live, "d", "two.test", 2);
        let session = FlowStore::new(dir.path().join("session"), StoreLimits::default());
        let x = begin(&session, "d", "x.test", 3);
        let y = begin(&session, "d", "y.test", 4);
        assert_eq!((a, b), (x, y), "ids collide across stores");
        (live, session, [a, b])
    }

    #[test]
    fn session_open_never_shows_live_matches_on_session_rows() {
        let dir = tempfile::tempdir().expect("dir");
        let (live, session, [_, b]) = live_and_session(&dir);
        let mut v = TrafficView::default();
        v.pull(&live, 1);
        v.set_query("body:k");
        let mut out = vec![];
        v.sync_search("d", &mut out);
        v.set_search(Some(snapshot("body:k", &[b], (2, 2, 0), true)));
        assert_eq!(hosts(&v, "d"), ["two.test"]);
        // A session opens: the live store's results name other rows there.
        v.pull(&session, 2);
        assert!(hosts(&v, "d").is_empty());
        out.clear();
        v.sync_search("d", &mut out);
        let again = ProxyCommand::Search {
            window: "d".into(),
            query: "body:k".into(),
        };
        assert_eq!(
            searches(&out),
            std::slice::from_ref(&again),
            "searched again"
        );
        // A late answer about the live store is not used either.
        v.set_search(Some(snapshot("body:k", &[b], (2, 2, 0), true)));
        assert!(hosts(&v, "d").is_empty());
        v.set_search(Some(over(2, snapshot("body:k", &[b], (2, 2, 0), true))));
        assert_eq!(hosts(&v, "d"), ["y.test"]);
        // Closing it goes back to the live store: searched again too.
        v.pull(&live, 3);
        assert!(hosts(&v, "d").is_empty());
        out.clear();
        v.sync_search("d", &mut out);
        assert_eq!(searches(&out), [again]);
    }

    #[test]
    fn stopped_search_restarts_or_clears_on_store_change() {
        let dir = tempfile::tempdir().expect("dir");
        let (live, session, [a, _]) = live_and_session(&dir);
        let mut v = TrafficView::default();
        v.pull(&live, 1);
        v.set_query("body:k");
        let mut out = vec![];
        v.sync_search("d", &mut out);
        // Stopped part way, with one match.
        v.set_search(Some(snapshot("body:k", &[a], (1, 2, 0), true)));
        assert_eq!(hosts(&v, "d"), ["one.test"]);
        v.pull(&session, 2);
        out.clear();
        v.sync_search("d", &mut out);
        assert_eq!(
            searches(&out),
            [ProxyCommand::Search {
                window: "d".into(),
                query: "body:k".into(),
            }],
            "it starts over on the new store"
        );
        assert!(hosts(&v, "d").is_empty());
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == SEARCH_STARTING), "{texts:?}");
        assert!(
            !texts.iter().any(|t| t.starts_with("Search stopped")),
            "{texts:?}"
        );
    }

    fn searches(out: &[Command]) -> Vec<ProxyCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Proxy(
                    p @ (ProxyCommand::Search { .. } | ProxyCommand::StopSearch { .. }),
                ) => Some(p.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn rows_hidden_until_content_is_known() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        let a = begin(&s, "d", "one.test", 1);
        let b = begin(&s, "d", "two.test", 2);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        v.set_query("host:test BODY:secret -header:x");
        let mut out = vec![];
        v.sync_search("d", &mut out);
        let want = ProxyCommand::Search {
            window: "d".into(),
            query: "BODY:secret -header:x".into(),
        };
        assert_eq!(searches(&out), [want]);
        // Sent once.
        out.clear();
        v.sync_search("d", &mut out);
        assert!(out.is_empty());
        assert!(hosts(&v, "d").is_empty(), "not known yet");
        v.set_search(Some(snapshot(
            "BODY:secret -header:x",
            &[b],
            (1, 2, 0),
            false,
        )));
        assert_eq!(hosts(&v, "d"), ["two.test"]);
        // Another query's results are not used.
        v.set_search(Some(snapshot("body:other", &[a, b], (2, 2, 0), true)));
        assert!(hosts(&v, "d").is_empty());
        // A change outside the content tokens keeps the search.
        v.set_search(Some(snapshot(
            "BODY:secret -header:x",
            &[a, b],
            (2, 2, 0),
            true,
        )));
        v.set_query("host:one BODY:secret -header:x");
        v.sync_search("d", &mut out);
        assert!(out.is_empty());
        assert_eq!(hosts(&v, "d"), ["one.test"]);
        // Without content keys the search ends and the rows show.
        v.set_query("host:test");
        v.sync_search("d", &mut out);
        assert_eq!(
            searches(&out),
            [ProxyCommand::StopSearch { window: "d".into() }]
        );
        assert_eq!(hosts(&v, "d"), ["one.test", "two.test"]);
    }

    #[test]
    fn searching_line_shows_progress_and_stop() {
        let (_dir, mut v) = two_devices();
        v.set_query("body:secret");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == SEARCH_STARTING), "{texts:?}");
        v.set_search(Some(snapshot("body:secret", &[], (120, 5000, 0), false)));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == "Searching bodies and headers: 120 of 5000 flows"),
            "{texts:?}"
        );
        let out = click_text(&mut v, DeviceKind::Research, "Stop");
        assert_eq!(
            searches(&out),
            [ProxyCommand::StopSearch { window: "d".into() }]
        );
        // Finished: what it found, no Stop.
        let id = v.rows()[0].id;
        v.set_search(Some(snapshot("body:secret", &[id], (2, 2, 0), true)));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t == "Searched 2 flows: 1 match"),
            "{texts:?}"
        );
        assert!(!texts.iter().any(|t| t == "Stop"), "{texts:?}");
        // Stopped part way.
        v.set_search(Some(snapshot("body:secret", &[], (40, 5000, 0), true)));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == "Search stopped after 40 of 5000 flows: 0 matches"),
            "{texts:?}"
        );
        // No line without content keys.
        v.set_query("host:one");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(!texts.iter().any(|t| t.starts_with("Search")), "{texts:?}");
    }

    #[test]
    fn unsearchable_count_is_said() {
        let (_dir, mut v) = two_devices();
        v.set_query("body:secret");
        let mut out = vec![];
        v.sync_search("d", &mut out);
        v.set_search(Some(snapshot("body:secret", &[], (5, 5, 3), true)));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("3 bodies couldn't be searched")),
            "{texts:?}"
        );
        v.set_search(Some(snapshot("body:secret", &[], (5, 5, 1), true)));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("1 body couldn't be searched")),
            "{texts:?}"
        );
        v.set_search(Some(snapshot("body:secret", &[], (5, 5, 0), true)));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            !texts.iter().any(|t| t.contains("couldn't be searched")),
            "{texts:?}"
        );
    }

    #[test]
    fn query_error_shows_inline_and_rest_applies() {
        let (_dir, mut v) = two_devices();
        v.set_query("host:one status:9x");
        assert_eq!(hosts(&v, "a"), ["one.test"], "the good token applies");
        let line = v.query_error_line().expect("error line");
        assert!(line.starts_with("status:9x: status is"), "{line}");
        v.set_query("host:one");
        assert_eq!(v.query_error_line(), None);
        // Drawn under the field.
        v.set_query("is:nothing");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t.starts_with("is:nothing: ")),
            "{texts:?}"
        );
    }

    #[test]
    fn sort_by_status_then_time_is_stable() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        let a = begin(&s, "d", "a.test", 1);
        let b = begin(&s, "d", "b.test", 2);
        let c = begin(&s, "d", "c.test", 3);
        begin(&s, "d", "pending.test", 4);
        s.respond(a, 200, vec![]);
        s.respond(b, 404, vec![]);
        s.respond(c, 200, vec![]);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        v.click_sort(SortKey::Status);
        assert_eq!(
            hosts(&v, "d"),
            ["pending.test", "a.test", "c.test", "b.test"]
        );
        v.click_sort(SortKey::Status);
        assert_eq!(
            hosts(&v, "d"),
            ["b.test", "a.test", "c.test", "pending.test"],
            "equal statuses keep their time order"
        );
        v.click_sort(SortKey::Time);
        assert_eq!(
            hosts(&v, "d"),
            ["a.test", "b.test", "c.test", "pending.test"]
        );
    }

    /// The texts of one pass in `ctx` (with where they were drawn).
    fn at(texts: &[(String, egui::Rect)], label: &str) -> egui::Rect {
        texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
    }

    /// A pass at time `t` with `events`; the texts drawn and where.
    fn pass_at(
        ctx: &egui::Context,
        v: &mut TrafficView,
        t: f64,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Rect)> {
        let mut out = vec![];
        let mut input = table::testing::input((1400.0, 900.0), events);
        input.time = Some(t);
        let mut output = ctx.run_ui(input, |ui| {
            v.ui(ui, "d", DeviceKind::Research, &mut None, &mut out)
        });
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect()
    }

    /// Passes of one tab over time, as the user drives it.
    struct Browse {
        ctx: egui::Context,
        t: f64,
    }

    impl Browse {
        fn new() -> Browse {
            Browse {
                ctx: egui::Context::default(),
                t: 0.0,
            }
        }

        fn frame(
            &mut self,
            v: &mut TrafficView,
            events: Vec<egui::Event>,
        ) -> Vec<(String, egui::Rect)> {
            self.t += 0.05;
            pass_at(&self.ctx, v, self.t, events)
        }

        /// Settles the layout and any scroll: the texts then drawn.
        fn settle(&mut self, v: &mut TrafficView) -> Vec<(String, egui::Rect)> {
            for _ in 0..20 {
                self.frame(v, vec![]);
            }
            self.frame(v, vec![])
        }

        /// The user scrolls the table by `dy` points with the wheel (up is
        /// positive) with the pointer on it.
        fn wheel(
            &mut self,
            v: &mut TrafficView,
            over: egui::Pos2,
            dy: f32,
        ) -> Vec<(String, egui::Rect)> {
            self.frame(v, vec![egui::Event::PointerMoved(over)]);
            let wheel = egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, dy),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Trackpad,
                modifiers: egui::Modifiers::NONE,
            };
            self.frame(v, vec![wheel]);
            self.settle(v)
        }

        fn click(&mut self, v: &mut TrafficView, at: egui::Pos2) {
            let [down, up] = table::testing::click_at(at);
            self.frame(v, down);
            self.frame(v, up);
        }
    }

    fn has(texts: &[(String, egui::Rect)], t: &str) -> bool {
        texts.iter().any(|(x, _)| x == t)
    }

    /// A store with flows `h000.test` … `h119.test`, one second apart.
    fn many_hosts(dir: &tempfile::TempDir) -> FlowStore {
        let s = store(dir, 500);
        for n in 0..120 {
            begin(&s, "d", &format!("h{n:03}.test"), n);
        }
        s
    }

    /// The first host row drawn.
    fn first_row(texts: &[(String, egui::Rect)]) -> (String, egui::Rect) {
        texts
            .iter()
            .find(|(x, _)| x.starts_with('h') && x.ends_with(".test"))
            .expect("a row")
            .clone()
    }

    /// The table's Host and Path cells are marked, and only the rows drawn
    /// are matched (the cache holds no more than those).
    #[test]
    fn url_cell_marked_for_visible_rows_only() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        let words: Vec<aemu_core::HighlightWord> = ["test", "/x"]
            .iter()
            .map(|p| aemu_core::HighlightWord {
                pattern: p.to_string(),
                regex: false,
                match_case: true,
                color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Yellow),
                on: true,
                session_only: false,
            })
            .collect();
        v.set_highlighter(&Arc::new(aemu_core::Highlighter::compile(&words, 1).0));
        let bg = crate::panels::marks::background(aemu_core::HighlightColor::Preset(
            aemu_core::PresetColor::Yellow,
        ));
        let ctx = egui::Context::default();
        let mut marked: Vec<(String, String)> = vec![];
        let mut drawn_rows = 0;
        for _ in 0..3 {
            marked.clear();
            let mut out = vec![];
            let input = table::testing::input((1400.0, 900.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", DeviceKind::Research, &mut None, &mut out)
            });
            output.textures_delta.clear();
            drawn_rows = 0;
            for c in &output.shapes {
                if let egui::Shape::Text(t) = &c.shape {
                    let job = &t.galley.job;
                    if job.text.starts_with('h') && job.text.ends_with(".test") {
                        drawn_rows += 1;
                    }
                    for sec in &job.sections {
                        if sec.format.background == bg {
                            let part = job
                                .text
                                .get(sec.byte_range.start.0..sec.byte_range.end.0)
                                .unwrap_or("");
                            marked.push((job.text.clone(), part.to_string()));
                        }
                    }
                }
            }
        }
        assert!(
            marked
                .iter()
                .any(|(t, m)| t.ends_with(".test") && m == "test"),
            "{marked:?}"
        );
        assert!(
            marked.iter().any(|(t, m)| t == "/x" && m == "/x"),
            "{marked:?}"
        );
        assert!(drawn_rows > 0 && drawn_rows < 120, "{drawn_rows}");
        let cached = v.cell_marks.len();
        assert!(
            cached > 0 && cached <= 2 * (drawn_rows + 2),
            "{cached} cached for {drawn_rows} rows drawn"
        );
    }

    #[test]
    fn auto_scroll_follows_newest_while_browsing() {
        // The owner's case: Auto scroll on (the default), the user scrolled
        // up and picked a row, then flows arrive.
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        let mut b = Browse::new();
        let texts = b.settle(&mut v);
        assert!(has(&texts, "h119.test"), "at the newest first");
        let over = at(&texts, "h110.test").center();
        let texts = b.wheel(&mut v, over, 600.0);
        assert!(!has(&texts, "h119.test"), "scrolled up");
        b.click(&mut v, first_row(&texts).1.center());
        assert_eq!(v.selected_ids().len(), 1);
        for n in 0..3 {
            begin(&s, "d", &format!("new{n}.test"), 500 + n);
            v.pull(&s, 1);
            let texts = b.settle(&mut v);
            assert!(has(&texts, &format!("new{n}.test")), "flow {n} shown");
            // Scrolling by hand again doesn't turn it off.
            b.wheel(&mut v, over, 600.0);
            assert!(v.auto_scroll);
        }
    }

    /// Draws `v` browsed away from the newest (scrolled up), then a flow
    /// `add` puts in the store arrives: the first host row drawn before and
    /// after.
    fn arrival_while_scrolled_up(
        v: &mut TrafficView,
        s: &FlowStore,
        add: impl FnOnce(&FlowStore),
    ) -> (String, String, Vec<(String, egui::Rect)>) {
        v.pull(s, 1);
        let mut b = Browse::new();
        let texts = b.settle(v);
        let over = at(&texts, "h110.test").center();
        let texts = b.wheel(v, over, 600.0);
        let before = first_row(&texts).0;
        add(s);
        v.pull(s, 1);
        let texts = b.settle(v);
        (before, first_row(&texts).0, texts)
    }

    #[test]
    fn hidden_flow_does_not_scroll() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView::default();
        v.set_query("-host:zzz.test");
        let (before, after, texts) = arrival_while_scrolled_up(&mut v, &s, |s| {
            begin(s, "d", "zzz.test", 500);
        });
        assert_eq!(before, after, "the filter hides it: the table stays");
        assert!(!has(&texts, "h119.test"));
        // A shown one still moves it.
        begin(&s, "d", "new.test", 501);
        v.pull(&s, 1);
        let texts = Browse::new().settle(&mut v);
        assert!(has(&texts, "new.test"));
    }

    #[test]
    fn auto_scroll_follows_a_flow_that_starts_matching() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 500);
        for n in 0..120 {
            let id = begin(&s, "d", &format!("h{n:03}.test"), n);
            s.respond(id, 500, vec![]);
        }
        let mut v = TrafficView::default();
        v.set_query("status:500");
        let (before, after, texts) = arrival_while_scrolled_up(&mut v, &s, |s| {
            begin(s, "d", "late.test", 500);
        });
        // Pending, it doesn't match yet: the table stays.
        assert_eq!(before, after);
        assert!(!has(&texts, "late.test"));
        // Its 500 arrives (an update, not a new row): now it matches, and
        // the table follows it.
        let late = s
            .summaries_since(0, 1000)
            .rows
            .iter()
            .find(|r| r.host == "late.test")
            .map(|r| r.id)
            .expect("late flow");
        s.respond(late, 500, vec![]);
        v.pull(&s, 1);
        let texts = Browse::new().settle(&mut v);
        assert!(has(&texts, "late.test"), "{texts:?}");
    }

    #[test]
    fn other_device_flow_does_not_scroll() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView::default();
        let (before, after, texts) = arrival_while_scrolled_up(&mut v, &s, |s| {
            begin(s, "other", "zzz.test", 500);
        });
        assert_eq!(before, after, "another device's flow: the table stays");
        assert!(!has(&texts, "zzz.test") && !has(&texts, "h119.test"));
    }

    #[test]
    fn auto_scroll_keeps_selection_and_inspector() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        let mut b = Browse::new();
        let texts = b.settle(&mut v);
        let over = at(&texts, "h110.test").center();
        let texts = b.wheel(&mut v, over, 600.0);
        let (host, pos) = first_row(&texts);
        b.click(&mut v, pos.center());
        v.inspector.tab = crate::panels::inspector::InspectTab::Headers;
        b.settle(&mut v);
        let (chosen, focus) = (v.selected_ids().clone(), v.focus);
        assert!(focus.is_some(), "{host} is in the inspector");
        begin(&s, "d", "new.test", 500);
        v.pull(&s, 1);
        let texts = b.settle(&mut v);
        assert!(has(&texts, "new.test"));
        assert_eq!(v.selected_ids(), &chosen, "the selection stays");
        assert_eq!(v.focus, focus, "the inspector stays on the flow");
        assert_eq!(
            v.inspector.tab,
            crate::panels::inspector::InspectTab::Headers
        );
    }

    #[test]
    fn auto_scroll_under_other_sort_reveals_newest_row() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView {
            sort: (SortKey::Host, false),
            ..TrafficView::default()
        };
        v.pull(&s, 1);
        let mut b = Browse::new();
        let texts = b.settle(&mut v);
        assert!(has(&texts, "h119.test"), "the newest row (last by host)");
        // The user scrolls to the top.
        let over = at(&texts, "h110.test").center();
        let texts = b.wheel(&mut v, over, 5000.0);
        assert!(has(&texts, "h000.test"));
        // The newest sorts last: the table scrolls to its row.
        begin(&s, "d", "zzz.test", 500);
        v.pull(&s, 1);
        let texts = b.settle(&mut v);
        assert!(has(&texts, "zzz.test"));
        assert!(!has(&texts, "h000.test"));
        // The next sorts first: back up to its row.
        begin(&s, "d", "aaa.test", 501);
        v.pull(&s, 1);
        let texts = b.settle(&mut v);
        assert!(has(&texts, "aaa.test"));
    }

    #[test]
    fn auto_scroll_with_time_descending_keeps_top() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView {
            sort: (SortKey::Time, true),
            ..TrafficView::default()
        };
        v.pull(&s, 1);
        assert!(
            v.scroll_to_top() && !v.scroll_to_end(),
            "the top, never the oldest"
        );
        let mut b = Browse::new();
        let texts = b.settle(&mut v);
        assert!(has(&texts, "h119.test"), "the newest on top");
        assert!(!has(&texts, "h000.test"));
        // Scrolled down by hand, a new flow brings the top back.
        let over = at(&texts, "h110.test").center();
        let texts = b.wheel(&mut v, over, -600.0);
        assert!(!has(&texts, "h119.test"), "scrolled down");
        begin(&s, "d", "new.test", 500);
        v.pull(&s, 1);
        let texts = b.settle(&mut v);
        assert!(has(&texts, "new.test"));
    }

    #[test]
    fn unchecked_never_scrolls() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView {
            auto_scroll: false,
            ..TrafficView::default()
        };
        v.pull(&s, 1);
        let mut b = Browse::new();
        let texts = b.settle(&mut v);
        assert!(has(&texts, "h000.test"), "unchecked: at the top");
        for sort in [
            (SortKey::Time, false),
            (SortKey::Time, true),
            (SortKey::Host, false),
        ] {
            v.sort = sort;
            begin(&s, "d", "zzz.test", 500);
            v.pull(&s, 1);
            assert!(!v.scroll_to_end() && !v.scroll_to_top());
            assert_eq!(v.scroll_row(&[0, 1]), None);
        }
        v.sort = (SortKey::Time, false);
        let texts = b.settle(&mut v);
        assert!(has(&texts, "h000.test") && !has(&texts, "zzz.test"));
    }

    #[test]
    fn auto_scroll_sits_above_the_filter_info() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        let texts = Browse::new().settle(&mut v);
        let (auto, info) = (at(&texts, AUTO_SCROLL), at(&texts, "i"));
        assert!(auto.bottom() <= info.top(), "{auto:?} above {info:?}");
        assert!(
            (auto.right() - info.right()).abs() < 12.0,
            "{auto:?} {info:?}"
        );
        assert!(!has(&texts, "paused"), "no paused state");
    }

    #[test]
    fn checking_auto_scroll_again_jumps_to_the_newest() {
        let dir = tempfile::tempdir().expect("dir");
        let s = many_hosts(&dir);
        let mut v = TrafficView {
            auto_scroll: false,
            ..TrafficView::default()
        };
        v.pull(&s, 1);
        let mut b = Browse::new();
        let texts = b.settle(&mut v);
        assert!(has(&texts, "h000.test"), "unchecked: at the top");
        b.click(&mut v, at(&texts, AUTO_SCROLL).center());
        assert!(v.auto_scroll);
        let texts = b.settle(&mut v);
        assert!(has(&texts, "h119.test"), "checked: the newest");
    }

    #[test]
    fn auto_scroll_is_saved_per_device() {
        let mut v = TrafficView::default();
        assert_eq!(v.ui_state().auto_scroll, Some(true));
        v.auto_scroll = false;
        let saved = v.ui_state();
        assert_eq!(saved.auto_scroll, Some(false));
        let mut other = TrafficView::default();
        other.restore_ui(&saved);
        assert!(!other.auto_scroll);
        // A file from before the switch existed keeps the default.
        let mut old = TrafficView::default();
        old.restore_ui(&aemu_core::TrafficUi::default());
        assert!(old.auto_scroll);
    }

    #[test]
    fn tls_rejected_rows_show_the_label_for_the_current_status() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        let id = begin(&s, "d", "pinned.test", 1);
        s.finish(id, FlowState::TlsRejected);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        let row = &v.rows()[0];
        let ct = "Likely blocked by Certificate Transparency (Android 17)";
        let pin = "Client rejected the certificate (pinning or untrusted CA)";
        assert_eq!(status_text(row, 37, true), ct);
        assert_eq!(status_text(row, 37, false), pin);
        assert_eq!(status_text(row, 35, true), pin);
        // The tab draws it from the device's status now.
        v.api = 37;
        v.system_trusted = true;
        assert!(drawn(&mut v, DeviceKind::Research).iter().any(|t| t == ct));
        v.system_trusted = false;
        assert!(drawn(&mut v, DeviceKind::Research).iter().any(|t| t == pin));
        // Other states.
        let ok = begin(&s, "d", "ok.test", 2);
        s.respond(ok, 204, vec![]);
        let failed = begin(&s, "d", "fail.test", 3);
        s.finish(failed, FlowState::Error("upstream refused".into()));
        v.pull(&s, 1);
        let by_host = |h: &str| v.rows().iter().find(|r| r.host == h).expect("row").clone();
        assert_eq!(status_text(&by_host("ok.test"), 37, true), "204");
        assert_eq!(
            status_text(&by_host("fail.test"), 37, true),
            "Error: upstream refused"
        );
        // The reason shows in the cell itself, not only on hover.
        assert!(
            drawn(&mut v, DeviceKind::Research)
                .iter()
                .any(|t| t == "Error: upstream refused")
        );
    }

    /// One pass of the tab: its commands and the texts drawn (with where).
    fn pass(
        ctx: &egui::Context,
        v: &mut TrafficView,
        kind: DeviceKind,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let input = table::testing::input((1400.0, 900.0), events);
        let mut output = ctx.run_ui(input, |ui| v.ui(ui, "d", kind, &mut None, &mut out));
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

    /// The texts the tab draws (after a first pass that lays it out).
    fn drawn(v: &mut TrafficView, kind: DeviceKind) -> Vec<String> {
        let ctx = egui::Context::default();
        pass(&ctx, v, kind, vec![]);
        let (_, texts) = pass(&ctx, v, kind, vec![]);
        texts.into_iter().map(|(t, _)| t).collect()
    }

    /// Clicks the text `label` drawn by the tab; the commands it sent.
    fn click_text(v: &mut TrafficView, kind: DeviceKind, label: &str) -> Vec<Command> {
        let ctx = egui::Context::default();
        pass(&ctx, v, kind, vec![]);
        let (_, texts) = pass(&ctx, v, kind, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let mut out = pass(&ctx, v, kind, down).0;
        out.extend(pass(&ctx, v, kind, up).0);
        out
    }

    #[test]
    fn footer_split_keeps_both_headers_and_caps_an_open_body() {
        for available in [120.0, 300.0, 900.0] {
            for want in [None, Some(40.0), Some(2000.0)] {
                let s = footer_split(available, want);
                assert!(s.main >= 0.0 && s.body >= 0.0, "{available} {want:?}");
                assert!(
                    s.main + s.body + FOOTER_HEADERS + FOOTER_GAP <= available + 0.01,
                    "{available} {want:?}: {s:?}"
                );
            }
        }
        // Shut: everything but the headers goes to the table.
        assert_eq!(
            footer_split(300.0, None),
            FooterSplit {
                main: 300.0 - FOOTER_HEADERS - FOOTER_GAP,
                body: 0.0
            }
        );
        // A short body gets what it wants; a tall one its cap.
        assert_eq!(footer_split(900.0, Some(40.0)).body, 40.0);
        assert_eq!(footer_split(900.0, Some(2000.0)).body, FOOTER_BODY_CAP);
        // A small tab keeps the table's minimum first.
        let s = footer_split(300.0, Some(2000.0));
        assert!(s.main >= MIN_MAIN, "{s:?}");
        assert!(s.body > 0.0, "{s:?}");
    }

    #[test]
    fn footer_headers_fit_when_the_tab_is_300_points_tall() {
        for open in [None, Some(0), Some(1), Some(2)] {
            let mut v = TrafficView {
                running: true,
                ..TrafficView::default()
            };
            v.cert.open = open == Some(0);
            v.capture_open = open == Some(1);
            v.rules.open = open == Some(2);
            let ctx = egui::Context::default();
            let mut texts = vec![];
            for _ in 0..3 {
                let mut out = vec![];
                let input = table::testing::input((1000.0, 300.0), vec![]);
                let mut output = ctx.run_ui(input, |ui| {
                    v.ui(ui, "d", DeviceKind::Research, &mut None, &mut out);
                });
                output.textures_delta.clear();
                texts = output
                    .shapes
                    .iter()
                    .filter_map(|c| match &c.shape {
                        egui::Shape::Text(t) => {
                            Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
            }
            let at = |want: &str| {
                texts
                    .iter()
                    .find(|(t, _)| t == want)
                    .unwrap_or_else(|| panic!("{want} in {texts:?}"))
                    .1
            };
            let (cert, capture) = (at(CERT_TITLE), at(CAPTURE_TITLE));
            let rules = at(rules::SECTION_TITLE);
            assert!(rules.max.y <= 300.0, "{open:?}: {rules:?}");
            assert!(cert.max.y < capture.min.y, "{open:?}");
            assert!(capture.max.y < rules.min.y, "{open:?}");
            assert!((cert.min.x - rules.min.x).abs() < 2.0, "{open:?}");
            // The titles share one column (up to the glyphs' side bearing).
            assert!(
                (cert.min.x - capture.min.x).abs() < 2.0,
                "{open:?}: {cert:?} {capture:?}"
            );
        }
    }

    #[test]
    fn opening_one_footer_section_shuts_the_other() {
        let mut v = TrafficView::default();
        v.cert.open = true;
        click_text(&mut v, DeviceKind::Research, CAPTURE_TITLE);
        assert!(v.capture_open);
        assert!(!v.cert.open);
        click_text(&mut v, DeviceKind::Research, CERT_TITLE);
        assert!(v.cert.open);
        assert!(!v.capture_open);
        // The row's status line toggles it too.
        click_text(&mut v, DeviceKind::Research, CAPTURE_STATUS);
        assert!(v.capture_open);
        assert!(!v.cert.open);
        click_text(&mut v, DeviceKind::Research, rules::SECTION_TITLE);
        assert!(v.rules.open);
        assert!(!v.capture_open && !v.cert.open);
        click_text(&mut v, DeviceKind::Research, rules::SECTION_TITLE);
        assert!(!v.rules.open, "a second click shuts it");
    }

    #[test]
    fn play_device_shows_the_app_name_reason_without_hover() {
        assert_eq!(app_names_note(DeviceKind::PlayStore), APP_NAMES_PLAY);
        assert_eq!(app_names_note(DeviceKind::Research), APP_NAMES_GUESS);
        let mut v = TrafficView::default();
        // A note in the Filters and tools section.
        v.prefs.filters_open = true;
        let texts = drawn(&mut v, DeviceKind::PlayStore);
        assert!(texts.iter().any(|t| t == APP_NAMES_PLAY), "{texts:?}");
        // Said once; beside the picker only the short reason.
        assert_eq!(
            texts.iter().filter(|t| *t == APP_NAMES_PLAY).count(),
            1,
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t == APP_PICKER_OFF), "{texts:?}");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == APP_NAMES_GUESS), "{texts:?}");
        // The App column's cells say when a name is inferred.
        assert_eq!(columns()[2].title, "App");
    }

    #[test]
    fn proxy_switch_disabled_when_device_not_running() {
        assert_eq!(proxy_availability(false, false), Err(NOT_RUNNING));
        assert_eq!(proxy_availability(true, false), Ok(()));
        assert_eq!(proxy_availability(true, true), Err(PROXY_WAIT));
        assert!(matches!(
            proxy_command("d", true),
            Command::Proxy(ProxyCommand::Enable(d)) if d == "d"
        ));
        assert!(matches!(
            proxy_command("d", false),
            Command::Proxy(ProxyCommand::Disable(d)) if d == "d"
        ));
        // A stopped device's switch sends nothing.
        let mut v = TrafficView::default();
        assert!(click_text(&mut v, DeviceKind::Research, "Proxy").is_empty());
        // A running device's sends Enable, once, until the core answers.
        v.running = true;
        let out = click_text(&mut v, DeviceKind::Research, "Proxy");
        assert!(
            matches!(
                out.as_slice(),
                [Command::Proxy(ProxyCommand::Enable(d))] if d == "d"
            ),
            "{out:?}"
        );
        assert!(click_text(&mut v, DeviceKind::Research, "Proxy").is_empty());
        v.set_proxy(ProxyStatus {
            on: true,
            port: Some(41234),
            quic_blocked: Some(true),
            error: None,
        });
        assert!(
            drawn(&mut v, DeviceKind::Research)
                .iter()
                .any(|t| t == "On · 127.0.0.1:41234")
        );
        let out = click_text(&mut v, DeviceKind::Research, "Proxy");
        assert!(matches!(
            out.as_slice(),
            [Command::Proxy(ProxyCommand::Disable(d))] if d == "d"
        ));
    }

    #[test]
    fn untrusted_ca_warning_shows_over_the_table_and_opens_the_certificate_section() {
        use super::super::certs::{DeviceCertView, GUIDE_LABEL, INSTALL_LABEL, UNTRUSTED_WARNING};
        use aemu_core::{CertCommand, CertCurrency, CertStatus, TrustStore};
        let cert = |status| DeviceCertView {
            status,
            currency: CertCurrency::Current,
            identity: None,
            detail: None,
        };
        let on = ProxyStatus {
            on: true,
            port: Some(41234),
            quic_blocked: Some(true),
            error: None,
        };
        let has = |texts: &[String], want: &str| texts.iter().any(|t| t == want);
        // Proxy off: no warning, the section stays shut.
        let mut v = TrafficView {
            running: true,
            ..TrafficView::default()
        };
        v.cert.set_status(cert(CertStatus::NotTrusted));
        assert!(!has(
            &drawn(&mut v, DeviceKind::Research),
            UNTRUSTED_WARNING
        ));
        assert!(!v.cert.open);
        // Proxy on and not trusted: the line over the table, with Install,
        // and the Certificate section opens by itself.
        v.set_proxy(on.clone());
        let ctx = egui::Context::default();
        pass(&ctx, &mut v, DeviceKind::Research, vec![]);
        let (_, texts) = pass(&ctx, &mut v, DeviceKind::Research, vec![]);
        let at = |want: &str| {
            texts
                .iter()
                .find(|(t, _)| t == want)
                .unwrap_or_else(|| panic!("{want} in {texts:?}"))
                .1
        };
        assert!(at(UNTRUSTED_WARNING).max.y <= at("Waiting for traffic…").min.y);
        assert!(at(INSTALL_LABEL).min.y < at("Waiting for traffic…").min.y);
        assert!(v.cert.open);
        let out = click_text(&mut v, DeviceKind::Research, INSTALL_LABEL);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Certs(CertCommand::Install(d))] if d == "d"
            ),
            "{out:?}"
        );
        // Closed by the user while the warning stays: it stays closed.
        v.cert.open = false;
        drawn(&mut v, DeviceKind::Research);
        assert!(!v.cert.open);
        // Trusted: no warning.
        v.cert
            .set_status(cert(CertStatus::Trusted(TrustStore::System)));
        assert!(!has(
            &drawn(&mut v, DeviceKind::Research),
            UNTRUSTED_WARNING
        ));
        // A Play Store device not yet verified: the guide.
        let mut v = TrafficView {
            running: true,
            ..TrafficView::default()
        };
        v.set_proxy(on);
        v.cert
            .set_status(cert(CertStatus::Unknown("Use Verify to check".into())));
        let texts = drawn(&mut v, DeviceKind::PlayStore);
        assert!(
            has(&texts, UNTRUSTED_WARNING) && has(&texts, GUIDE_LABEL),
            "{texts:?}"
        );
        assert!(!has(&texts, INSTALL_LABEL));
        let out = click_text(&mut v, DeviceKind::PlayStore, GUIDE_LABEL);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Certs(CertCommand::PlayGuide(d))] if d == "d"
            ),
            "{out:?}"
        );
        // No status heard yet counts as not trusted.
        let mut v = TrafficView {
            running: true,
            ..TrafficView::default()
        };
        v.set_proxy(ProxyStatus {
            on: true,
            ..ProxyStatus::default()
        });
        assert!(has(&drawn(&mut v, DeviceKind::Research), UNTRUSTED_WARNING));
    }

    #[test]
    fn quic_switch_disabled_on_play_with_reason() {
        assert_eq!(
            quic_availability(DeviceKind::PlayStore, true, true, false),
            Err(QUIC_NEEDS_ROOT)
        );
        assert_eq!(
            quic_availability(DeviceKind::Research, true, false, false),
            Err(QUIC_PROXY_OFF)
        );
        assert_eq!(
            quic_availability(DeviceKind::Research, false, false, false),
            Err(NOT_RUNNING)
        );
        assert_eq!(
            quic_availability(DeviceKind::Research, true, true, false),
            Ok(())
        );
        // Its answer would end the pending switch early.
        assert_eq!(
            quic_availability(DeviceKind::Research, true, true, true),
            Err(PROXY_WAIT)
        );
        // On a Play Store device the switch sends nothing; on a Research
        // device with the proxy on it switches the block.
        let mut v = TrafficView {
            running: true,
            ..TrafficView::default()
        };
        v.set_proxy(ProxyStatus {
            on: true,
            port: Some(1),
            quic_blocked: None,
            error: None,
        });
        v.prefs.filters_open = true;
        assert!(click_text(&mut v, DeviceKind::PlayStore, "Block QUIC").is_empty());
        v.set_proxy(ProxyStatus {
            on: true,
            port: Some(1),
            quic_blocked: Some(true),
            error: None,
        });
        let out = click_text(&mut v, DeviceKind::Research, "Block QUIC");
        assert!(matches!(
            out.as_slice(),
            [Command::Proxy(ProxyCommand::SetQuicBlock { device, on: false })] if device == "d"
        ));
    }

    #[test]
    fn remove_hsts_checkbox_disabled_without_proxy() {
        assert_eq!(hsts_availability(true, false, false), Err(QUIC_PROXY_OFF));
        assert_eq!(hsts_availability(false, false, false), Err(NOT_RUNNING));
        assert_eq!(hsts_availability(true, true, true), Err(PROXY_WAIT));
        assert_eq!(hsts_availability(true, true, false), Ok(()));
        assert_eq!(
            REMOVE_HSTS_HOVER,
            "Deletes the Strict-Transport-Security header from responses, so sites can't newly mark themselves HTTPS-only in the device's apps. Responses it changed are marked as edited."
        );
        // Proxy off: shown, but a click sends nothing.
        let mut v = TrafficView {
            running: true,
            ..TrafficView::default()
        };
        v.prefs.filters_open = true;
        assert!(
            drawn(&mut v, DeviceKind::PlayStore)
                .iter()
                .any(|t| t == REMOVE_HSTS_LABEL)
        );
        assert!(click_text(&mut v, DeviceKind::PlayStore, REMOVE_HSTS_LABEL).is_empty());
        // Proxy on: it switches, on Play Store devices too.
        v.set_proxy(ProxyStatus {
            on: true,
            port: Some(1),
            quic_blocked: None,
            error: None,
        });
        let out = click_text(&mut v, DeviceKind::PlayStore, REMOVE_HSTS_LABEL);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Proxy(ProxyCommand::SetStripHsts { device, on: true })] if device == "d"
            ),
            "{out:?}"
        );
        // The core's answer: the active line shows while it is on.
        assert!(!drawn(&mut v, DeviceKind::PlayStore).contains(&REMOVING_HSTS.to_owned()));
        let state = |device: &str, on: bool| Event::RemoveHsts {
            device: device.into(),
            on,
            error: None,
        };
        v.on_event("d", &state("other", true));
        assert!(!drawn(&mut v, DeviceKind::PlayStore).contains(&REMOVING_HSTS.to_owned()));
        v.on_event("d", &state("d", true));
        assert!(drawn(&mut v, DeviceKind::PlayStore).contains(&REMOVING_HSTS.to_owned()));
        let out = click_text(&mut v, DeviceKind::PlayStore, REMOVE_HSTS_LABEL);
        assert!(matches!(
            out.as_slice(),
            [Command::Proxy(ProxyCommand::SetStripHsts { on: false, .. })]
        ));
        // The proxy going off (or the device stopping) ends it.
        v.set_proxy(ProxyStatus::default());
        assert!(!drawn(&mut v, DeviceKind::PlayStore).contains(&REMOVING_HSTS.to_owned()));
        v.on_event("d", &state("d", true));
        v.device_stopped();
        assert!(!drawn(&mut v, DeviceKind::PlayStore).contains(&REMOVING_HSTS.to_owned()));
    }

    #[test]
    fn clear_asks_first_and_is_off_on_a_saved_session() {
        assert_eq!(clear_availability(true, false), Err(SESSION_NO_CLEAR));
        assert_eq!(clear_availability(false, true), Err(NOTHING_TO_CLEAR));
        assert_eq!(clear_availability(false, false), Ok(()));
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        begin(&s, "d", "a.test", 1);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.prefs.filters_open = true;
        // The first click only asks.
        assert!(click_text(&mut v, DeviceKind::Research, CLEAR_FLOWS).is_empty());
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == "Clear the recorded traffic of every device?"),
            "{texts:?}"
        );
        // The confirmation's Clear, under the section.
        let ctx = egui::Context::default();
        pass(&ctx, &mut v, DeviceKind::Research, vec![]);
        let (_, texts) = pass(&ctx, &mut v, DeviceKind::Research, vec![]);
        let at = texts
            .iter()
            .rev()
            .find(|(t, _)| t == "Clear")
            .expect("confirm")
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let mut out = pass(&ctx, &mut v, DeviceKind::Research, down).0;
        out.extend(pass(&ctx, &mut v, DeviceKind::Research, up).0);
        assert!(
            matches!(out.as_slice(), [Command::Proxy(ProxyCommand::Clear)]),
            "{out:?}"
        );
    }

    #[test]
    fn proxy_state_events_reach_the_tab_and_captures_reach_the_section() {
        let event = Event::ProxyState {
            device: "d".into(),
            on: true,
            port: Some(5555),
            quic_blocked: Some(false),
            error: Some(aemu_core::UserError {
                title: "Couldn't block QUIC\u{202e}.".into(),
                next_step: "Try again.".into(),
                details: String::new(),
            }),
        };
        let (device, status) = ProxyStatus::of_event(&event).expect("status");
        assert_eq!(device, "d");
        assert_eq!((status.on, status.port), (true, Some(5555)));
        let error = status.error.clone().expect("error");
        assert!(error.starts_with("Couldn't block QUIC") && error.ends_with("Try again."));
        assert!(!error.contains('\u{202e}'), "made plain");
        let mut v = TrafficView::default();
        v.set_proxy(status);
        assert!(drawn(&mut v, DeviceKind::Research).contains(&error));
        v.on_event(
            "d",
            &Event::Captures {
                device: "d".into(),
                files: vec![],
            },
        );
        v.isolation = Some(HostIsolation::Unavailable("no root".into()));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == "Host services not blocked: no root"),
            "{texts:?}"
        );
    }

    #[test]
    fn app_filter_sets_and_removes_the_package_token() {
        assert_eq!(
            set_package_query("host:a -package:y status:4xx", Some("com.b")),
            "host:a -package:y status:4xx package:=com.b"
        );
        assert_eq!(
            set_package_query("package:old host:a", Some("com.b")),
            "host:a package:=com.b"
        );
        assert_eq!(set_package_query("host:a package:=com.b", None), "host:a");
        assert_eq!(
            set_package_query("type:\"text/html\" PACKAGE:x", None),
            "type:\"text/html\""
        );
        assert_eq!(set_package_query("", Some("a b")), "package:\"=a b\"");
        assert_eq!(
            package_in_query("host:a package:com.x").as_deref(),
            Some("com.x")
        );
        assert_eq!(package_in_query("package:\"a b\"").as_deref(), Some("a b"));
        assert_eq!(package_in_query("-package:x"), None);
        // Through the view: the query text changes and filters.
        let (_dir, mut v) = two_devices();
        v.set_query("host:three");
        v.pick_app(Some("unknown"));
        assert_eq!(v.query_text, "host:three package:=unknown");
        assert_eq!(hosts(&v, "a"), ["three.test"]);
        v.pick_app(None);
        assert_eq!(v.query_text, "host:three");
        // A picked app is the whole name; a typed token is text in it.
        v.pick_app(Some("com.typed"));
        assert_eq!(v.app_shown(), "com.typed (inferred)");
        v.set_query("package:com.typed");
        assert_eq!(v.app_shown(), "contains com.typed (inferred)");
        v.set_query("");
        assert_eq!(v.app_shown(), ALL_APPS);
        assert_eq!(
            app_filter_availability(DeviceKind::PlayStore),
            Err(APP_PICKER_OFF)
        );
        assert_eq!(app_filter_availability(DeviceKind::Research), Ok(()));
    }

    #[test]
    fn app_list_comes_from_the_rows_and_is_capped() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 1000);
        for i in 0..300u64 {
            s.begin(
                NewFlow {
                    started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                    device: "d".into(),
                    conn: i,
                    method: "GET".into(),
                    scheme: "https".into(),
                    host: "h.test".into(),
                    path: "/".into(),
                    protocol: None,
                    transport: Transport::Tcp,
                    origin: aemu_core::Origin::Device,
                },
                vec![],
            );
            let name = if i == 7 {
                "com.evil\u{202e}x".to_string()
            } else {
                format!("com.app{:03}", 299 - i)
            };
            s.set_package_for_conn("d", i, name);
        }
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        let apps = v.app_choices();
        assert_eq!(apps.len(), MAX_APPS);
        assert_eq!(apps[0], "com.app000", "sorted");
        assert!(apps.windows(2).all(|w| w[0] < w[1]));
        assert!(apps.iter().all(|a| !a.contains('\u{202e}')), "made plain");
        // The combo offers All apps, unknown and the apps, each inferred.
        let labels = app_labels(&apps);
        assert_eq!(labels[0], ALL_APPS);
        assert_eq!(labels[1], "unknown (inferred)");
        assert_eq!(labels[2], "com.app000 (inferred)");
    }

    #[test]
    fn traffic_help_names_every_key() {
        let help = traffic_help_text();
        for key in aemu_core::FLOW_QUERY_KEYS {
            assert!(help.contains(&format!("{key}:")), "{key} in {help}");
        }
        for v in aemu_core::FLOW_IS_VALUES {
            assert!(help.contains(&format!("is:{v}")), "is:{v} in {help}");
        }
        assert!(help.contains("-host:google.com"));
    }

    #[test]
    fn compare_needs_exactly_two_selected() {
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        let a = begin(&s, "d", "a.test", 1);
        s.respond(a, 200, vec![]);
        let b = begin(&s, "d", "b.test", 2);
        s.respond(b, 404, vec![]);
        begin(&s, "d", "c.test", 3);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        let shown = v.visible("d");
        assert_eq!(v.compare_pair(), None);
        v.click_row(&shown, 0, Modifiers::NONE);
        assert_eq!(v.compare_pair(), None, "one row");
        assert!(!v.compare_selected());
        assert_eq!(v.mode(), TrafficMode::Flows);
        v.click_row(&shown, 1, Modifiers::COMMAND);
        v.click_row(&shown, 2, Modifiers::COMMAND);
        assert_eq!(v.compare_pair(), None, "three rows");
        v.click_row(&shown, 2, Modifiers::COMMAND);
        let pair = v.compare_pair().expect("two rows");
        // The older flow is the first side.
        assert!(pair.0 < pair.1);
        assert!(!v.strip_modes().contains(&TrafficMode::Compare));
        assert!(v.compare_selected());
        assert_eq!(v.mode(), TrafficMode::Compare);
        // Compare is in the strip while it is open.
        assert!(v.strip_modes().contains(&TrafficMode::Compare));
        let c = v.compare.as_mut().expect("open");
        c.wait();
        assert!(c.changes() >= 1);
        v.close_compare();
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert!(!v.strip_modes().contains(&TrafficMode::Compare));
        // Without a comparison open, Compare can't be shown.
        v.set_mode(TrafficMode::Compare);
        assert_eq!(v.mode(), TrafficMode::Flows);
    }

    #[test]
    fn inspector_asks_for_a_row_and_shows_the_focused_one() {
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        let a = begin(&s, "d", "a.test", 1);
        s.respond(a, 201, vec![]);
        begin(&s, "d", "b.test", 2);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == SELECT_A_REQUEST), "{texts:?}");
        // Several rows chosen: the one clicked last is shown.
        let shown = v.visible("d");
        v.click_row(&shown, 1, Modifiers::NONE);
        v.click_row(&shown, 0, Modifiers::COMMAND);
        assert_eq!(v.selected_ids().len(), 2);
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t == "GET https://a.test/x HTTP/1.1"),
            "{texts:?}"
        );
        assert!(!texts.iter().any(|t| t == SELECT_A_REQUEST));
    }

    #[test]
    fn redirect_rows_show_package_without_inferred() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        begin(&s, "d", "a.test", 1);
        let mut inferred = s.summaries_since(0, 10).rows.remove(0);
        inferred.package = Some("com.a".into());
        let mut redirected = inferred.clone();
        redirected.app_source = aemu_core::AppSource::Redirect;
        // The column's title names no source: each cell says its own.
        assert_eq!(columns()[2].title, "App");
        assert_eq!(cell_text(&inferred, 2, 34, false), "com.a (inferred)");
        assert_eq!(cell_text(&redirected, 2, 34, false), "com.a");
        let hover = cell_hover(&redirected, 2, 34, false).expect("hover");
        assert!(!hover.contains("inferred"), "{hover}");
        assert!(hover.contains("redirect"), "{hover}");
        let hover = cell_hover(&inferred, 2, 34, false).expect("hover");
        assert!(hover.contains("inferred"), "{hover}");
        // A shared uid's label shows plainly, its device text made harmless.
        redirected.package = Some("shared uid: com.a, com.b\u{202e}".into());
        assert_eq!(
            cell_text(&redirected, 2, 34, false),
            sanitize_line("shared uid: com.a, com.b\u{202e}", false)
        );
        // Nothing named: no claim either way.
        let mut unknown = inferred.clone();
        unknown.package = None;
        assert_eq!(cell_text(&unknown, 2, 34, false), "unknown");
        // The inspector's row says the same.
        assert_eq!(
            super::super::inspector::app_row(&inferred).0,
            "App (inferred)"
        );
        let (label, value) = super::super::inspector::app_row(&redirected);
        assert_eq!(label, "App");
        assert!(!value.contains("inferred"), "{value}");
    }

    #[test]
    fn redirect_line_finds_the_rows_it_couldnt_redirect() {
        let mut v = TrafficView {
            running: true,
            ..Default::default()
        };
        v.proxy.on = true;
        let mut row = aemu_core::RedirectRow {
            package: "com.a".into(),
            packages: vec!["com.a".into()],
            uid: 10_123,
            other_ports: 2,
            failed: false,
        };
        v.redirects = vec![row.clone()];
        let texts = drawn(&mut v, DeviceKind::Research);
        let line = redirect_line(&v.redirects);
        assert!(texts.contains(&line), "{texts:?}");
        assert!(line.contains("com.a"), "{line}");
        assert!(
            line.contains(&super::super::redirect::other_ports_line(2)),
            "{line}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t == super::super::redirect::NOTE_NO_SNI),
            "{texts:?}"
        );
        // The jump shows the rows the default filter hides.
        click_text(
            &mut v,
            DeviceKind::Research,
            super::super::redirect::SHOW_REFUSED,
        );
        assert_eq!(v.query_text, "method:connect is:error");
        assert_eq!(v.mode, TrafficMode::Flows);
        // A failed entry says so.
        row.failed = true;
        v.redirects = vec![row];
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t == aemu_core::REDIRECT_PARTIAL),
            "{texts:?}"
        );
    }

    #[test]
    fn path_cell_marks_edited_and_sent_rows() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        begin(&s, "d", "a.test", 1);
        let plain = s.summaries_since(0, 10).rows.remove(0);
        assert_eq!(cell_text(&plain, PATH_COL, 34, false), "/x");
        let mut edited = plain.clone();
        edited.res_edit.rules = true;
        assert_eq!(cell_text(&edited, PATH_COL, 34, false), "✎ /x");
        let mut sent = plain.clone();
        sent.origin = aemu_core::Origin::Repeater;
        assert_eq!(cell_text(&sent, PATH_COL, 34, false), "↻ /x");
        let mut both = sent.clone();
        both.req_edit.hand = true;
        assert_eq!(cell_text(&both, PATH_COL, 34, false), "✎ ↻ /x");
        let mut ws = plain.clone();
        ws.scheme = "wss".into();
        assert_eq!(cell_text(&ws, PATH_COL, 34, false), "⇄ /x");
        let hover = cell_hover(&ws, PATH_COL, 34, false).expect("hover");
        assert!(hover.contains("WebSocket"), "{hover}");
        // The hover says what the marks mean (they are in none of egui's
        // own fonts; eframe's system fonts draw them, as the shortcuts'
        // arrows).
        let hover = cell_hover(&both, PATH_COL, 34, false).expect("hover");
        assert!(hover.contains("Edited"), "{hover}");
        assert!(hover.contains("Sent by you"), "{hover}");
    }

    #[test]
    fn the_split_is_kept_within_bounds() {
        let mut v = TrafficView::default();
        v.drag_split(-10_000.0, 500.0);
        assert!((v.split() - MIN_SPLIT).abs() < 1e-6);
        v.drag_split(10_000.0, 500.0);
        assert!((v.split() - MAX_SPLIT).abs() < 1e-6);
    }

    #[test]
    fn columns_hide_the_extra_ones_first_when_narrow() {
        let cols = columns();
        let titles: Vec<&str> = cols.iter().map(|c| c.title).collect();
        assert_eq!(
            titles,
            [
                "Time", "Device", "App", "Method", "Host", "⚑", "✎", "Path", "Status", "Kind",
                "Type", "Proto", "Req", "Res", "Duration"
            ]
        );
        assert_eq!(COLUMN_NAMES.len(), cols.len());
        let wide = table::fitting_columns(&cols, 5000.0, 10.0);
        assert_eq!(wide.visible.len(), 15);
        // Narrower: Device, Type, Proto, Req and Res go before the others.
        let first_five: BTreeSet<usize> = (0..15)
            .filter(|&i| {
                let mut w = 5000.0;
                loop {
                    let fit = table::fitting_columns(&cols, w, 10.0);
                    if fit.visible.len() <= 10 {
                        return !fit.visible.contains(&i);
                    }
                    w -= 10.0;
                }
            })
            .collect();
        assert_eq!(first_five, BTreeSet::from([1, 10, 11, 12, 13]));
    }

    fn saved_prefs(out: &[Command]) -> Option<TrafficPrefs> {
        out.iter().rev().find_map(|c| match c {
            Command::SetTrafficPrefs(p) => Some(p.clone()),
            _ => None,
        })
    }

    /// A CONNECT row as the proxy records it: `scheme` and how it ended.
    fn connect_row(s: &FlowStore, host: &str, scheme: &str, state: FlowState, secs: i64) {
        let id = s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).expect("time"),
                device: "d".into(),
                conn: 1,
                method: "CONNECT".into(),
                scheme: scheme.into(),
                host: host.into(),
                path: String::new(),
                protocol: None,
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        );
        s.finish(id, state);
    }

    /// A store with a TLS-rejected, a raw-tunnel, a refused CONNECT, two
    /// CONNECT rows that ended normally and a request.
    fn tunnel_store(dir: &tempfile::TempDir) -> Arc<FlowStore> {
        let s = Arc::new(store(dir, 100));
        connect_row(&s, "rejected.test", "https", FlowState::TlsRejected, 1);
        connect_row(&s, "raw.test", "tunnel", FlowState::Complete, 2);
        connect_row(
            &s,
            "refused.test",
            "https",
            FlowState::Error("refused".into()),
            3,
        );
        connect_row(&s, "tun1.test", "https", FlowState::Complete, 4);
        connect_row(&s, "tun2.test", "https", FlowState::Complete, 5);
        begin(&s, "d", "c.test", 6);
        s
    }

    #[test]
    fn fresh_device_hides_connect_and_shows_no_banner() {
        let dir = tempfile::tempdir().expect("dir");
        let s = tunnel_store(&dir);
        let mut v = TrafficView::default();
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        // CONNECT starts unchecked: every CONNECT row is hidden, the
        // rejected and refused ones too (owner decision 2026-12-18).
        assert_eq!(hosts(&v, "d"), ["c.test"]);
        assert_eq!(filt::read(v.query_text()).methods_off, ["connect"]);
        v.prefs.filters_open = true;
        let texts = drawn(&mut v, DeviceKind::Research);
        // The default counts as no filter.
        assert!(texts.iter().any(|t| t == FILTERS_AND_TOOLS), "{texts:?}");
        assert!(
            !texts.iter().any(|t| t.starts_with("Filters and tools (")),
            "{texts:?}"
        );
        for m in [
            TrafficMode::Findings,
            TrafficMode::Map,
            TrafficMode::Timeline,
        ] {
            v.set_mode(m);
            let texts = drawn(&mut v, DeviceKind::Research);
            assert!(!has_banner(&texts), "{m:?}: {texts:?}");
        }
        v.set_mode(TrafficMode::Flows);
        // Ticking CONNECT shows every row; Reset filters hides them again.
        click_text(&mut v, DeviceKind::Research, "CONNECT");
        assert_eq!(v.query_text, "");
        assert_eq!(hosts(&v, "d").len(), 6);
        click_text(&mut v, DeviceKind::Research, "Reset filters");
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        assert_eq!(hosts(&v, "d"), ["c.test"]);
        // Another filter on top of the default counts one and shows the banner.
        v.set_query("-method:connect host:c.test");
        v.set_mode(TrafficMode::Map);
        assert!(has_banner(&drawn(&mut v, DeviceKind::Research)));
    }

    #[test]
    fn connect_unchecked_hides_rejected_and_failed_connect_rows() {
        let dir = tempfile::tempdir().expect("dir");
        let s = tunnel_store(&dir);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        assert!(!hosts(&v, "d").contains(&"rejected.test".to_string()));
        assert!(!hosts(&v, "d").contains(&"refused.test".to_string()));
        // The panel says so in text, without a hover.
        v.prefs.filters_open = true;
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t == filt::CONNECT_OFF_NOTE),
            "{texts:?}"
        );
        // TLS rejected checks CONNECT (every TLS-rejected row is a
        // CONNECT), so its rows show.
        v.toggle_token("is:tls-rejected");
        assert_eq!(v.query_text, "is:tls-rejected");
        assert_eq!(hosts(&v, "d"), ["rejected.test"]);
        // The Status row's box does the same.
        v.set_query(filt::DEFAULT_QUERY);
        click_text(&mut v, DeviceKind::Research, "TLS rejected");
        assert_eq!(v.query_text, "is:tls-rejected");
        assert_eq!(hosts(&v, "d"), ["rejected.test"]);
        // Typed under the default, a line names it.
        v.set_query("-method:connect is:tls-rejected");
        let want = "CONNECT is unchecked, so is:tls-rejected can't show any row. Check CONNECT to see them.";
        assert!(
            drawn(&mut v, DeviceKind::Research)
                .iter()
                .any(|t| t == want),
            "{want}"
        );
        v.set_query("is:error");
        assert_eq!(hosts(&v, "d"), ["refused.test"]);
        // The TLS rejections view isn't narrowed by the Flows filter.
        v.set_query(filt::DEFAULT_QUERY);
        v.set_mode(TrafficMode::TlsRejections);
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t.contains("rejected.test")),
            "{texts:?}"
        );
    }

    #[test]
    fn a_jump_to_a_flow_not_listed_keeps_the_filter() {
        // Review T8 (deferred): a flow this window can't list (another
        // device's) must not cost the user their filter.
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        begin(&s, "d", "a.test", 1);
        let elsewhere = begin(&s, "other", "b.test", 2);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        v.set_query("host:a.test");
        let got = v.show_flow_part("d", elsewhere, FlowPart::Url);
        assert_eq!(got, Err(super::super::highlights::FLOW_NOT_LISTED));
        assert_eq!(v.query_text, "host:a.test");
        assert_eq!(hosts(&v, "d"), ["a.test"]);
    }

    #[test]
    fn a_failed_jump_keeps_the_view_and_the_selection() {
        // Re-review: nothing of the window changes when the flow can't be
        // listed, the view and the chosen rows included.
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        let mine = begin(&s, "d", "a.test", 1);
        let elsewhere = begin(&s, "other", "b.test", 2);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        v.selected = BTreeSet::from([mine]);
        v.focus = Some(mine);
        v.anchor = Some(mine);
        v.set_mode(TrafficMode::Map);
        let reveal = v.nav.reveal;
        let got = v.show_flow_part("d", elsewhere, FlowPart::Url);
        assert_eq!(got, Err(super::super::highlights::FLOW_NOT_LISTED));
        assert_eq!(v.mode(), TrafficMode::Map);
        assert_eq!(v.selected, BTreeSet::from([mine]));
        assert_eq!(v.focus, Some(mine));
        assert_eq!(v.anchor, Some(mine));
        assert_eq!(v.nav.reveal, reveal);
    }

    #[test]
    fn tls_show_flows_then_tls_rejected_off_gives_back_the_default() {
        // Re-review B-I1: Show flows checked CONNECT for its rows, not the
        // user, so turning TLS rejected off unchecks it again.
        let mut v = TrafficView::default();
        v.show_tls_flows(&super::super::tlsreject::show_flows_query(
            Some("com.example.app"),
            &[],
        ));
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert_eq!(v.query_text, "is:tls-rejected package:=com.example.app");
        v.toggle_token("is:tls-rejected");
        assert_eq!(v.query_text, "package:=com.example.app -method:connect");
    }

    #[test]
    fn a_restored_tls_rejected_filter_turned_off_gives_back_the_default() {
        let mut v = TrafficView::default();
        v.restore_ui(&aemu_core::TrafficUi {
            query: Some("is:tls-rejected".into()),
            ..Default::default()
        });
        v.toggle_token("is:tls-rejected");
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        // A restored filter with CONNECT checked by hand (no CONNECT-only
        // token) stays as it is.
        let mut v = TrafficView::default();
        v.restore_ui(&aemu_core::TrafficUi {
            query: Some(String::new()),
            ..Default::default()
        });
        v.toggle_token("is:tls-rejected");
        v.toggle_token("is:tls-rejected");
        assert_eq!(v.query_text, "");
    }

    #[test]
    fn a_typed_tls_rejected_turned_off_gives_back_the_default() {
        // Typed over the default: CONNECT is checked by the typing only
        // because the token came with it.
        let mut v = TrafficView::default();
        v.type_query("is:tls-rejected");
        assert_eq!(v.query_text, "is:tls-rejected");
        v.toggle_token("is:tls-rejected");
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        // Typing never rewrites the text being typed.
        let mut v = TrafficView::default();
        v.type_query("is:tls-rejected");
        v.type_query("is:tls-reject");
        assert_eq!(v.query_text, "is:tls-reject");
    }

    #[test]
    fn tls_rejected_on_then_off_gives_back_the_default() {
        // Final review B I1: the chip checked CONNECT for its rows; turning
        // it off again unchecks it, so the CONNECT rows stay hidden.
        let mut v = TrafficView::default();
        v.prefs.filters_open = true;
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        click_text(&mut v, DeviceKind::Research, "TLS rejected");
        assert_eq!(v.query_text, "is:tls-rejected");
        click_text(&mut v, DeviceKind::Research, "TLS rejected");
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        // The same through the Quick chip's toggle.
        v.toggle_token("is:tls-rejected");
        v.toggle_token("is:tls-rejected");
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        // CONNECT checked by the user first stays checked.
        v.set_query("");
        v.toggle_token("is:tls-rejected");
        v.toggle_token("is:tls-rejected");
        assert_eq!(v.query_text, "");
    }

    #[test]
    fn clear_filter_is_offered_whenever_the_query_is_not_the_default() {
        // CONNECT checked and nothing else: not the default, so Clear
        // filter goes back to it.
        let mut v = TrafficView::default();
        v.prefs.filters_open = true;
        v.set_query("");
        click_text(&mut v, DeviceKind::Research, CLEAR_FILTER);
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        assert!(filt::quick_note(false).ends_with("not only this one's."));
    }

    #[test]
    fn saved_tunnel_plain_query_is_rewritten_on_load() {
        let mut v = TrafficView::default();
        v.restore_ui(&aemu_core::TrafficUi {
            query: Some("-tunnel:plain host:x".into()),
            ..Default::default()
        });
        assert_eq!(v.query_text, "-method:connect host:x");
        let mut v = TrafficView::default();
        v.restore_ui(&aemu_core::TrafficUi {
            query: Some("-tunnel:plain".into()),
            ..Default::default()
        });
        assert_eq!(v.query_text, filt::DEFAULT_QUERY);
        assert_eq!(filt::active_count(&v.query_text), 0);
    }

    #[test]
    fn quick_chips_agree_with_the_checkboxes() {
        let mut v = TrafficView::default();
        v.prefs.filters_open = true;
        // Upper case is the Errors filter too: the chip turns it off.
        v.set_query("IS:ERROR");
        click_text(&mut v, DeviceKind::Research, "Errors");
        assert_eq!(v.query_text, "");
        // Quoted text keeps its spaces.
        v.set_query("body:\"a  b\"");
        click_text(&mut v, DeviceKind::Research, "Errors");
        assert_eq!(v.query_text, "body:\"a  b\" is:error");
        click_text(&mut v, DeviceKind::Research, "TLS rejected");
        assert_eq!(v.query_text, "body:\"a  b\" is:error is:tls-rejected");
        click_text(&mut v, DeviceKind::Research, "Errors");
        assert_eq!(v.query_text, "body:\"a  b\" is:tls-rejected");
    }

    #[test]
    fn filter_explanations_are_text_not_hover() {
        let mut v = TrafficView::default();
        v.prefs.filters_open = true;
        let texts = drawn(&mut v, DeviceKind::Research);
        for want in [
            "Unchecked methods are hidden. Other: any method not listed here.",
            "CONNECT is unchecked, so every CONNECT row is hidden, failed and TLS-rejected ones too. The TLS rejections view still lists pinning failures.",
            "All shows every kind; pick kinds to show only those.",
            "Unchecked statuses are hidden (No response also hides requests still waiting). Errors only: failed in the proxy or upstream. TLS rejected: the app refused the proxy's certificate.",
            "Nothing to reset: this is the filter a new tab starts with.",
            "Errors and TLS rejected are the Status row's filters. Clear filter goes back to the default (nothing is filtered now). All devices shows every device's traffic, not only this one's.",
            "Adds package: to the filter; app names are a best guess.",
        ] {
            assert!(texts.iter().any(|t| t == want), "{want} in {texts:?}");
        }
        v.set_query("host:a");
        let texts = drawn(&mut v, DeviceKind::Research);
        for want in [
            "Back to the filter a new tab starts with: every flow but CONNECT rows.",
            "Errors and TLS rejected are the Status row's filters. Clear filter goes back to the default. All devices shows every device's traffic, not only this one's.",
        ] {
            assert!(texts.iter().any(|t| t == want), "{want} in {texts:?}");
        }
        assert!(
            !texts.iter().any(|t| t.starts_with("CONNECT is unchecked")),
            "{texts:?}"
        );
    }

    #[test]
    fn typed_tokens_the_boxes_cant_show_are_named_under_their_row() {
        let mut v = TrafficView::default();
        v.prefs.filters_open = true;
        v.set_query("method:post -kind:image status:2xx");
        let texts = drawn(&mut v, DeviceKind::Research);
        for want in [
            "Also filtered by the filter text: method:post",
            "Also filtered by the filter text: -kind:image",
            "Also filtered by the filter text: status:2xx",
        ] {
            assert!(texts.iter().any(|t| t == want), "{want} in {texts:?}");
        }
        // CONNECT unchecked hides every row these name.
        v.set_query("-method:connect is:tunnel");
        let texts = drawn(&mut v, DeviceKind::Research);
        let want =
            "CONNECT is unchecked, so is:tunnel can't show any row. Check CONNECT to see them.";
        assert!(texts.iter().any(|t| t == want), "{texts:?}");
    }

    #[test]
    fn device_picker_keeps_out_devices_whose_name_only_starts_alike() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        begin(&s, "Pixel", "one.test", 1);
        begin(&s, "Pixel 7", "seven.test", 2);
        let mut v = TrafficView::default();
        v.pull(&s, 1);
        v.set_all_devices(true);
        v.set_query(&filt::set_device("", "Pixel"));
        assert_eq!(hosts(&v, "Pixel"), ["one.test"]);
        v.set_query(&filt::set_device("", "pixel 7"));
        assert_eq!(hosts(&v, "Pixel"), ["seven.test"]);
        // Typed without =, it is text in the name.
        v.set_query("device:pixel");
        assert_eq!(hosts(&v, "Pixel"), ["one.test", "seven.test"]);
    }

    #[test]
    fn device_filter_is_exact_and_ends_with_all_devices() {
        let (_dir, mut v) = two_devices();
        v.set_all_devices(true);
        v.set_query(&filt::set_device("host:o", "a"));
        assert_eq!(v.query_text, "host:o device:=a");
        assert_eq!(hosts(&v, "a"), ["one.test"]);
        // Turning All devices off drops the device filter.
        v.set_all_devices(false);
        assert_eq!(v.query_text, "host:o");
        // A device: token typed (or kept) keeps its row in sight.
        v.prefs.filters_open = true;
        v.set_query("device:b");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == "Device"), "{texts:?}");
    }

    #[test]
    fn plain_connect_hidden_by_default() {
        let dir = tempfile::tempdir().expect("dir");
        let s = tunnel_store(&dir);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        for plain in ["raw.test", "tun1.test", "tun2.test"] {
            assert!(
                !hosts(&v, "d").contains(&plain.to_string()),
                "{plain} hidden"
            );
        }
        // The CONNECT box shows them, with its hover saying what it does.
        v.prefs.filters_open = true;
        click_text(&mut v, DeviceKind::Research, "CONNECT");
        assert_eq!(hosts(&v, "d").len(), 6);
        assert!(filt::CONNECT_HOVER.starts_with("Show CONNECT rows"));
    }

    #[test]
    fn every_connect_row_shows_with_connect_ticked() {
        let dir = tempfile::tempdir().expect("dir");
        let s = tunnel_store(&dir);
        let mut v = TrafficView::default();
        v.set_query("");
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        assert_eq!(
            hosts(&v, "d"),
            [
                "rejected.test",
                "raw.test",
                "refused.test",
                "tun1.test",
                "tun2.test",
                "c.test"
            ]
        );
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(!texts.iter().any(|t| t.contains("hidden")), "{texts:?}");
        // is:tunnel still finds the CONNECT rows that ended normally.
        v.set_query("is:tunnel");
        assert_eq!(hosts(&v, "d"), ["tun1.test", "tun2.test"]);
        // The TLS rejected chip and checkbox find the rejected row.
        v.set_query("");
        v.toggle_token("is:tls-rejected");
        assert_eq!(hosts(&v, "d"), ["rejected.test"]);
        v.set_query(&filt::set_is("", "tls-rejected", true));
        assert_eq!(hosts(&v, "d"), ["rejected.test"]);
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == "1 of 6 flows"), "{texts:?}");
    }

    #[test]
    fn a_play_store_device_without_the_certificate_shows_its_rejected_rows() {
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        connect_row(&s, "pinned.test", "https", FlowState::TlsRejected, 1);
        connect_row(&s, "untrusted.test", "https", FlowState::TlsRejected, 2);
        let mut v = TrafficView::default();
        // CONNECT ticked (it starts unchecked).
        v.set_query("");
        v.set_source(Arc::clone(&s), 1);
        let texts = drawn(&mut v, DeviceKind::PlayStore);
        assert!(
            !texts.iter().any(|t| t == "No flows match the filter."),
            "{texts:?}"
        );
        for host in ["pinned.test", "untrusted.test"] {
            assert!(texts.iter().any(|t| t == host), "{host} in {texts:?}");
        }
    }

    #[test]
    fn settings_prefs_apply_once_and_keep_what_the_user_typed() {
        let mut v = TrafficView::default();
        let mut p = TrafficPrefs::default();
        v.set_query("host:a");
        v.set_prefs(&p);
        assert_eq!(v.query_text, "host:a", "prefs never touch the query");
        p.filters_open = true;
        v.set_prefs(&p);
        assert!(v.filters_open());
        v.prefs.filters_open = false;
        v.set_prefs(&p);
        assert!(!v.filters_open(), "the same prefs again change nothing");
    }

    #[test]
    fn column_choice_keeps_one_on_and_is_saved() {
        let mut v = TrafficView::default();
        let mut out = vec![];
        assert_eq!(v.columns_on().len(), 15, "every column by default");
        v.set_column(4, false, &mut out);
        assert!(!v.columns_on().contains(&4));
        let saved = saved_prefs(&out).and_then(|p| p.columns).expect("saved");
        assert_eq!(saved, ["nohost"]);
        for i in 0..15 {
            v.set_column(i, false, &mut out);
        }
        assert_eq!(v.columns_on().len(), 1, "the last one stays on");
        v.reset_columns(&mut out);
        assert_eq!(v.columns_on().len(), 15);
        assert_eq!(saved_prefs(&out).map(|p| p.columns), Some(None));
        // From the settings (a window whose columns aren't its own):
        // unknown names are ignored; none known is the default.
        let mut v = TrafficView::default();
        v.set_prefs(&TrafficPrefs {
            columns: Some(vec!["status".into(), "bogus".into(), "path".into()]),
            ..TrafficPrefs::default()
        });
        assert_eq!(
            v.columns_on(),
            [FINDINGS_COL, EDITED_COL, PATH_COL, PATH_COL + 1],
            "and the columns added since"
        );
        v.set_prefs(&TrafficPrefs {
            columns: Some(vec!["bogus".into()]),
            ..TrafficPrefs::default()
        });
        assert_eq!(v.columns_on().len(), 15);
    }

    #[test]
    fn only_the_columns_on_are_drawn_and_the_kind_column_shows_the_kind() {
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        let a = begin(&s, "d", "a.test", 1);
        s.respond(
            a,
            200,
            vec![aemu_core::Header {
                name: "Content-Type".into(),
                value: b"image/png".to_vec(),
            }],
        );
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.set_prefs(&TrafficPrefs {
            columns: Some(vec!["path".into(), "status".into(), "kind".into()]),
            ..TrafficPrefs::default()
        });
        let texts = drawn(&mut v, DeviceKind::Research);
        for t in ["Path", "Status", "Kind", "Image"] {
            assert!(texts.iter().any(|x| x == t), "{t} in {texts:?}");
        }
        for t in ["Host", "Method", "Duration"] {
            assert!(!texts.iter().any(|x| x == t), "{t} in {texts:?}");
        }
        let row = &v.rows()[0];
        assert_eq!(cell_text(row, 9, 37, false), "Image");
    }

    #[test]
    fn filters_panel_counts_tokens_and_its_controls_edit_the_query() {
        let mut v = TrafficView::default();
        v.set_query("host:a");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t == "Filters and tools (1)"),
            "{texts:?}"
        );
        assert!(!texts.iter().any(|t| t.contains("tunnels")), "{texts:?}");
        let out = click_text(&mut v, DeviceKind::Research, "Filters and tools (1)");
        assert!(v.filters_open());
        assert_eq!(saved_prefs(&out).map(|p| p.filters_open), Some(true));
        click_text(&mut v, DeviceKind::Research, "GET");
        assert_eq!(v.query_text, "host:a -method:get");
        // CONNECT is a method like the others.
        let out = click_text(&mut v, DeviceKind::Research, "CONNECT");
        assert_eq!(v.query_text, "host:a -method:get -method:connect");
        assert_eq!(saved_prefs(&out), None);
        click_text(&mut v, DeviceKind::Research, "CONNECT");
        assert_eq!(v.query_text, "host:a -method:get");
        click_text(&mut v, DeviceKind::Research, "Images");
        assert_eq!(v.query_text, "host:a -method:get kind:image");
        click_text(&mut v, DeviceKind::Research, "4xx");
        assert_eq!(v.query_text, "host:a -method:get kind:image -status:4xx");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t == "Filters and tools (4)"),
            "{texts:?}"
        );
        // The device dropdown only in all-devices mode.
        assert!(!texts.iter().any(|t| t == "Device"), "{texts:?}");
        v.set_all_devices(true);
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == "Device"), "{texts:?}");
        click_text(&mut v, DeviceKind::Research, "Reset filters");
        assert_eq!(
            v.query_text,
            filt::DEFAULT_QUERY,
            "the default hides CONNECT"
        );
    }

    fn three_held() -> Vec<HeldView> {
        (1..=3)
            .map(crate::panels::intercept::testing::request)
            .collect()
    }

    #[test]
    fn strip_shows_waiting_count() {
        let mut v = TrafficView::default();
        let shown = drawn(&mut v, DeviceKind::Research);
        assert!(shown.contains(&"Flows".to_owned()), "{shown:?}");
        assert!(shown.contains(&"Intercept".to_owned()), "{shown:?}");
        v.set_held(three_held(), Instant::now());
        let shown = drawn(&mut v, DeviceKind::Research);
        assert!(shown.contains(&"Intercept · 3".to_owned()), "{shown:?}");
        // The strip switches the view.
        click_text(&mut v, DeviceKind::Research, "Intercept · 3");
        assert_eq!(v.mode(), TrafficMode::Intercept);
        click_text(&mut v, DeviceKind::Research, "Flows");
        assert_eq!(v.mode(), TrafficMode::Flows);
        // Flows, Intercept and Repeater are offered.
        assert_eq!(
            TrafficMode::SHOWN,
            [
                TrafficMode::Flows,
                TrafficMode::Intercept,
                TrafficMode::Repeater,
                TrafficMode::Findings,
                TrafficMode::Map,
                TrafficMode::Timeline,
                TrafficMode::TlsRejections
            ]
        );
    }

    #[test]
    fn intercept_line_shows_in_flows_while_on() {
        let mut v = TrafficView {
            running: true,
            ..TrafficView::default()
        };
        v.set_held(three_held(), Instant::now());
        let line = "Intercept is on · 3 waiting".to_owned();
        assert!(!drawn(&mut v, DeviceKind::Research).contains(&line));
        let state = |device: &str, on: bool| Event::InterceptState {
            device: device.into(),
            on,
            error: None,
        };
        v.on_event("d", &state("other", true));
        assert!(!drawn(&mut v, DeviceKind::Research).contains(&line));
        v.on_event("d", &state("d", true));
        let shown = drawn(&mut v, DeviceKind::Research);
        assert!(shown.contains(&line), "{shown:?}");
        click_text(&mut v, DeviceKind::Research, "Show");
        assert_eq!(v.mode(), TrafficMode::Intercept);
        // Not in the Intercept view itself, and gone when it goes off.
        assert!(!drawn(&mut v, DeviceKind::Research).contains(&line));
        v.set_mode(TrafficMode::Flows);
        v.on_event("d", &state("d", false));
        assert!(!drawn(&mut v, DeviceKind::Research).contains(&line));
        // A stop ends it too.
        v.on_event("d", &state("d", true));
        v.device_stopped();
        assert!(!drawn(&mut v, DeviceKind::Research).contains(&line));
    }

    #[test]
    fn held_items_are_pulled_only_after_a_change_and_the_list_only_when_shown() {
        let mut v = TrafficView {
            running: true,
            ..TrafficView::default()
        };
        let changed = Event::InterceptChanged { device: "d".into() };
        let now = Instant::now();
        // Nothing changed: nothing to pull, also later (no per-second tick).
        assert_eq!(v.held_pull(now), HeldPull::Nothing);
        // Flows shown: only the count.
        v.on_event("d", &changed);
        assert_eq!(v.held_pull(now), HeldPull::Count);
        assert_eq!(v.held_pull(now), HeldPull::Nothing, "taken once");
        v.set_held_count(3);
        let shown = drawn(&mut v, DeviceKind::Research);
        assert!(shown.contains(&"Intercept · 3".to_owned()), "{shown:?}");
        // The Intercept view shows: the list it missed, once.
        v.set_mode(TrafficMode::Intercept);
        drawn(&mut v, DeviceKind::Research);
        let later = Instant::now();
        assert_eq!(v.held_pull(later), HeldPull::List);
        v.set_held(three_held(), later);
        assert_eq!(v.held_pull(later), HeldPull::Nothing);
        assert_eq!(
            v.held_pull(later + std::time::Duration::from_secs(1)),
            HeldPull::Nothing,
            "the countdown ticks locally"
        );
        v.on_event("d", &changed);
        assert_eq!(v.held_pull(later), HeldPull::List);
        // The view not drawn lately (another tab): the count again.
        v.on_event("d", &changed);
        assert_eq!(
            v.held_pull(later + std::time::Duration::from_secs(10)),
            HeldPull::Count
        );
        // The open item's body is asked for once, then arrives.
        let mut full = crate::panels::intercept::testing::request(1);
        full.body = aemu_core::HeldBody::Text("a=1".into());
        let mut light = three_held();
        light[0].body = aemu_core::HeldBody::TextLen { len: 3 };
        let mut v = TrafficView::default();
        v.set_held(light, later);
        assert_eq!(v.take_body_wanted(), Some(HeldId(1)));
        assert_eq!(v.take_body_wanted(), None);
        v.set_held_body(HeldId(1), Some(full));
        assert_eq!(
            v.intercept.editor().and_then(|e| e.body.clone()).as_deref(),
            Some("a=1")
        );
    }

    #[test]
    fn pause_like_this_adds_host_and_path_tokens() {
        let row = crate::panels::intercept::testing::request(1).summary;
        assert_eq!(like_this_query(&row), "host:api.test path:/v1/items");
        let mut root = row.clone();
        root.path = "/".into();
        assert_eq!(like_this_query(&root), "host:api.test");
        let mut spaced = row.clone();
        spaced.path = "/a b?q".into();
        assert_eq!(like_this_query(&spaced), "host:api.test path:\"/a b\"");
        let mut long = row.clone();
        long.path = format!("/{}", "x".repeat(2000));
        assert!(like_this_query(&long).chars().count() <= MAX_QUERY_CHARS);
        // The settings change (other choices kept), Intercept goes on and
        // its view shows.
        let mut v = TrafficView {
            running: true,
            ..TrafficView::default()
        };
        v.set_intercept_settings(&InterceptSettings {
            requests: false,
            auto_forward_secs: 180,
            ..InterceptSettings::default()
        });
        let mut out = vec![];
        v.pause_like_this("d", &row, &mut out);
        match out.as_slice() {
            [
                Command::Intercept(InterceptCommand::SetSettings(s)),
                Command::Intercept(InterceptCommand::On(device)),
            ] => {
                assert_eq!(s.pause_when, "host:api.test path:/v1/items");
                assert!(s.requests);
                assert_eq!(s.auto_forward_secs, 180);
                assert_eq!(device, "d");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(v.mode(), TrafficMode::Intercept);
        // Already on: only the condition changes.
        v.on_event(
            "d",
            &Event::InterceptState {
                device: "d".into(),
                on: true,
                error: None,
            },
        );
        let mut out = vec![];
        v.pause_like_this("d", &row, &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Intercept(InterceptCommand::SetSettings(_))]
        ));
    }

    /// A tab on a store with flows to `a.test` and `b.test` on device `d`.
    fn filter_tab(dir: &tempfile::TempDir) -> TrafficView {
        let s = Arc::new(store(dir, 100));
        begin(&s, "d", "a.test", 1);
        begin(&s, "d", "b.test", 2);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        v
    }

    fn has_banner(texts: &[String]) -> bool {
        texts.iter().any(|t| t.starts_with("Filter on:"))
    }

    #[test]
    fn banner_shows_only_with_an_active_filter() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = filter_tab(&dir);
        let views = [
            TrafficMode::Findings,
            TrafficMode::Map,
            TrafficMode::Timeline,
        ];
        for m in views {
            v.set_mode(m);
            let texts = drawn(&mut v, DeviceKind::Research);
            assert!(!has_banner(&texts), "{m:?}: {texts:?}");
            assert!(!texts.iter().any(|t| t == CLEAR_FILTER), "{m:?}");
        }
        v.set_query("host:a.test");
        for m in views {
            v.set_mode(m);
            let texts = drawn(&mut v, DeviceKind::Research);
            assert!(
                texts
                    .iter()
                    .any(|t| t == "Filter on: host:a.test · showing 1 of 2 flows"),
                "{m:?}: {texts:?}"
            );
            assert!(texts.iter().any(|t| t == CLEAR_FILTER), "{m:?}");
        }
        // Not in Flows: the filter bar is there.
        v.set_mode(TrafficMode::Flows);
        assert!(!has_banner(&drawn(&mut v, DeviceKind::Research)));
        // A blank query is no filter.
        v.set_query("   ");
        v.set_mode(TrafficMode::Map);
        assert!(!has_banner(&drawn(&mut v, DeviceKind::Research)));
        // The query is made plain and cut.
        let text = filter_banner_text(&format!("host:\u{1b}x\u{202e}{}", "y".repeat(300)), 0, 9);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text}"
        );
        assert!(text.contains('…'), "{text}");
        assert!(text.chars().count() < 140, "{text}");
        assert!(text.ends_with(" · showing 0 of 9 flows"), "{text}");
    }

    #[test]
    fn banner_click_opens_flows_with_filters_expanded() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = filter_tab(&dir);
        v.set_query("host:a.test");
        v.set_mode(TrafficMode::Map);
        assert!(!v.filters_open());
        let out = click_text(
            &mut v,
            DeviceKind::Research,
            "Filter on: host:a.test · showing 1 of 2 flows",
        );
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert!(v.filters_open());
        assert_eq!(v.query_text(), "host:a.test", "the filter stays");
        assert!(
            out.iter()
                .any(|c| matches!(c, Command::SetTrafficPrefs(p) if p.filters_open)),
            "{out:?}"
        );
        // By keyboard: Tab to the banner, then Enter.
        let mut v = filter_tab(&dir);
        v.set_query("host:a.test");
        v.set_mode(TrafficMode::Timeline);
        let ctx = egui::Context::default();
        let key = |key, pressed| egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        let focused_pass = |v: &mut TrafficView, events| {
            let mut out = vec![];
            let mut input = table::testing::input((1400.0, 900.0), events);
            input.focused = true;
            let mut output = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", DeviceKind::Research, &mut None, &mut out)
            });
            output.textures_delta.clear();
            out
        };
        focused_pass(&mut v, vec![]);
        focused_pass(&mut v, vec![]);
        let mut reached = false;
        for _ in 0..30 {
            focused_pass(&mut v, vec![key(egui::Key::Tab, true)]);
            focused_pass(&mut v, vec![key(egui::Key::Tab, false)]);
            if ctx.memory(|m| m.focused()) == Some(filter_banner_id("d")) {
                reached = true;
                break;
            }
        }
        assert!(reached, "the banner takes the keyboard focus");
        let out = focused_pass(&mut v, vec![key(egui::Key::Enter, true)]);
        assert_eq!(v.mode(), TrafficMode::Flows);
        assert!(v.filters_open());
        assert!(
            out.iter()
                .any(|c| matches!(c, Command::SetTrafficPrefs(p) if p.filters_open)),
            "{out:?}"
        );
    }

    #[test]
    fn clear_filter_button_clears_and_stays() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = filter_tab(&dir);
        v.set_query("host:a.test");
        v.set_mode(TrafficMode::Map);
        click_text(&mut v, DeviceKind::Research, CLEAR_FILTER);
        assert_eq!(v.query_text(), filt::DEFAULT_QUERY);
        assert_eq!(v.mode(), TrafficMode::Map, "the view stays");
        assert!(!v.filters_open(), "the Filters panel is left as it was");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(!has_banner(&texts), "{texts:?}");
    }

    #[test]
    fn intercept_and_repeater_ignore_the_filter() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = filter_tab(&dir);
        v.set_held(three_held(), Instant::now());
        v.set_mode(TrafficMode::Intercept);
        let before = drawn(&mut v, DeviceKind::Research);
        assert!(before.iter().any(|t| t.contains("api.test")), "{before:?}");
        // A filter that matches none of the held items hides none of them.
        v.set_query("host:nothing.test");
        let after = drawn(&mut v, DeviceKind::Research);
        assert!(!has_banner(&after), "{after:?}");
        let held = |texts: &[String]| texts.iter().filter(|t| t.contains("api.test")).count();
        assert_eq!(held(&after), held(&before), "{after:?}");
        v.set_mode(TrafficMode::Repeater);
        assert!(!has_banner(&drawn(&mut v, DeviceKind::Research)));
    }

    /// The painted shapes of the Edited cell for `tag` (dark theme).
    fn pencil_shapes(tag: EditTag) -> Vec<egui::epaint::PathShape> {
        let ctx = egui::Context::default();
        ctx.set_visuals(egui::Visuals::dark());
        let mut shapes = vec![];
        for _ in 0..2 {
            let input = table::testing::input((200.0, 100.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                let p = crate::theme::palette_of(ui);
                edited_cell(ui, Some(tag), &p);
            });
            output.textures_delta.clear();
            shapes = output
                .shapes
                .into_iter()
                .filter_map(|c| match c.shape {
                    egui::Shape::Path(path) => Some(path),
                    _ => None,
                })
                .collect();
        }
        shapes
    }

    #[test]
    fn edited_column_shows_icon_for_hand_and_rule_edits() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = filter_tab(&dir);
        v.rows[0].req_edit.hand = true;
        v.rows[1].res_edit.rules = true;
        v.version += 1;
        assert_eq!(EditTag::of(&v.rows[0]), Some(EditTag::Hand));
        assert_eq!(EditTag::of(&v.rows[1]), Some(EditTag::Rule));
        // By hand wins over rules.
        let mut both = v.rows[1].clone();
        both.req_edit.hand = true;
        assert_eq!(EditTag::of(&both), Some(EditTag::Hand));
        // Filled in the accent by hand; outlined and muted by a rule.
        let p = crate::theme::DARK;
        let hand = pencil_shapes(EditTag::Hand);
        assert_eq!(hand.len(), 2, "body and tip");
        assert!(hand.iter().all(|s| s.fill == p.accent), "{hand:?}");
        let rule = pencil_shapes(EditTag::Rule);
        assert_eq!(rule.len(), 2);
        assert!(
            rule.iter().all(|s| s.fill == egui::Color32::TRANSPARENT
                && s.stroke.color == egui::epaint::ColorMode::Solid(p.muted)),
            "{rule:?}"
        );
        // The hover names the side and who.
        assert_eq!(
            edit_hover(&v.rows[0]).as_deref(),
            Some("Request changed in Intercept")
        );
        assert_eq!(
            edit_hover(&v.rows[1]).as_deref(),
            Some("Response changed by a rule (Match & Replace or Remove HSTS)")
        );
        assert_eq!(
            cell_hover(&both, EDITED_COL, 34, false).as_deref(),
            Some(
                "Request changed in Intercept\nResponse changed by a rule (Match & Replace or Remove HSTS)"
            )
        );
        let mut plain = v.rows[0].clone();
        plain.req_edit = Default::default();
        assert_eq!(edit_hover(&plain), None);
        // Drawn in the table: two pencils (four paths), on the rows edited.
        let ctx = egui::Context::default();
        let mut paths = 0;
        for _ in 0..2 {
            let input = table::testing::input((1400.0, 900.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", DeviceKind::Research, &mut None, &mut vec![]);
            });
            output.textures_delta.clear();
            paths = output
                .shapes
                .iter()
                .filter(|c| matches!(&c.shape, egui::Shape::Path(path) if path.points.len() <= 4 && path.closed))
                .count();
        }
        assert!(paths >= 4, "{paths}");
        // Hidden and sorted like the others.
        assert_eq!(columns()[EDITED_COL].hover, Some(EDITED_COL_HOVER));
        assert_eq!(SORT_KEYS[EDITED_COL], Some(SortKey::Edited));
        v.click_sort(SortKey::Edited);
        v.click_sort(SortKey::Edited);
        let first: Vec<FlowId> = v.visible("d").iter().map(|&k| v.rows[k].id).collect();
        assert_eq!(first[0], v.rows[0].id, "by hand first");
        assert_eq!(first[1], v.rows[1].id, "then by rules");
        let mut out = vec![];
        v.set_column(EDITED_COL, false, &mut out);
        assert!(!v.columns_on().contains(&EDITED_COL));
    }

    #[test]
    fn method_cell_no_longer_shows_edited_tag() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = filter_tab(&dir);
        v.rows[0].req_edit.hand = true;
        v.rows[1].res_edit.rules = true;
        v.version += 1;
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == "GET"), "{texts:?}");
        assert!(
            !texts.iter().any(|t| t == "Edited" || t == "Rule"),
            "{texts:?}"
        );
        assert_eq!(cell_text(&v.rows[0], 3, 34, false), "GET");
    }

    #[test]
    fn new_columns_show_for_users_with_a_saved_list() {
        let mut v = TrafficView::default();
        // A list saved by an earlier build: the columns that were on.
        v.set_prefs(&TrafficPrefs {
            columns: Some(vec!["time".into(), "host".into(), "path".into()]),
            ..TrafficPrefs::default()
        });
        assert_eq!(v.columns_on(), [0, 4, FINDINGS_COL, EDITED_COL, PATH_COL]);
        // Saved now: the hidden ones, so a column added later shows too.
        let mut out = vec![];
        v.set_column(FINDINGS_COL, false, &mut out);
        let saved = saved_prefs(&out).and_then(|p| p.columns).expect("saved");
        assert!(saved.contains(&"nofindings".to_string()), "{saved:?}");
        assert!(saved.contains(&"nodevice".to_string()), "{saved:?}");
        assert!(!saved.iter().any(|c| c == "noedited" || c == "nopath"));
        assert!(saved.iter().all(|c| {
            aemu_core::TrafficPrefs {
                columns: Some(vec![c.clone()]),
                ..TrafficPrefs::default()
            }
            .problem()
            .is_none()
        }));
        v.set_prefs(&TrafficPrefs {
            columns: Some(saved),
            ..TrafficPrefs::default()
        });
        assert_eq!(v.columns_on(), [0, 4, EDITED_COL, PATH_COL]);
        // Every column on again: nothing saved.
        v.reset_columns(&mut out);
        assert_eq!(saved_prefs(&out).map(|p| p.columns), Some(None));
    }

    #[test]
    fn filter_rows_have_no_gaps() {
        for kind in [DeviceKind::Research, DeviceKind::PlayStore] {
            let dir = tempfile::tempdir().expect("dir");
            let mut v = filter_tab(&dir);
            v.prefs.filters_open = true;
            let ctx = egui::Context::default();
            pass(&ctx, &mut v, kind, vec![]);
            let (_, texts) = pass(&ctx, &mut v, kind, vec![]);
            // The topmost text `label` below `below` (the Filters grid's
            // labels come before the table's column titles).
            let at = |label: &str, below: f32| {
                texts
                    .iter()
                    .filter(|(t, r)| t == label && r.center().y > below)
                    .map(|(_, r)| r.center().y)
                    .fold(f32::INFINITY, f32::min)
            };
            let host = at("Host", 0.0);
            let path = at("Path", host);
            let body = at("Body contains", path);
            let app = at("App", body);
            let size = at("Response size", app);
            assert!(size.is_finite(), "{kind:?}: {texts:?}");
            let step = path - host;
            assert!(step > 0.0, "{kind:?}");
            for (name, gap) in [("Body to App", app - body), ("App to size", size - app)] {
                assert!(
                    gap <= step * 1.5,
                    "{kind:?}: {name} is {gap} points, a row is {step}"
                );
            }
        }
        // The reason a Play Store device can't pick an app shows without
        // hover.
        let dir = tempfile::tempdir().expect("dir");
        let mut v = filter_tab(&dir);
        v.prefs.filters_open = true;
        let texts = drawn(&mut v, DeviceKind::PlayStore);
        let Err(why) = app_filter_availability(DeviceKind::PlayStore) else {
            panic!("the app filter needs root");
        };
        // Short beside the picker; the note about app names says the rest.
        assert_eq!(texts.iter().filter(|t| *t == why).count(), 1, "{texts:?}");
        assert_eq!(
            texts.iter().filter(|t| *t == APP_NAMES_PLAY).count(),
            1,
            "{texts:?}"
        );
    }

    /// The tools the Filters and tools section holds.
    const SECTION_TOOLS: [&str; 11] = [
        "Errors",
        "TLS rejected",
        CLEAR_FILTER,
        "All devices",
        CLEAR_FLOWS,
        "Export HAR…",
        "Save session…",
        "Open session…",
        "Block QUIC",
        REMOVE_HSTS_LABEL,
        APP_NAMES_GUESS,
    ];

    /// A running device with its proxy on, host services blocked.
    fn tools_tab(dir: &tempfile::TempDir) -> TrafficView {
        let mut v = filter_tab(dir);
        v.running = true;
        v.set_proxy(ProxyStatus {
            on: true,
            port: Some(62085),
            quic_blocked: Some(false),
            error: None,
        });
        v.isolation = Some(HostIsolation::Blocked);
        v
    }

    #[test]
    fn header_is_named_filters_and_tools_with_count() {
        assert_eq!(filters_title(0), "Filters and tools");
        assert_eq!(filters_title(2), "Filters and tools (2)");
        let dir = tempfile::tempdir().expect("dir");
        let mut v = filter_tab(&dir);
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == "Filters and tools"), "{texts:?}");
        v.set_query("host:a.test is:error");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t == "Filters and tools (2)"),
            "{texts:?}"
        );
        assert!(
            !texts.iter().any(|t| t.starts_with("Filters (")),
            "{texts:?}"
        );
    }

    #[test]
    fn collapsed_section_hides_tools_but_keeps_the_count() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = tools_tab(&dir);
        assert!(!v.filters_open());
        let texts = drawn(&mut v, DeviceKind::Research);
        for tool in SECTION_TOOLS.iter().chain(&["Columns"]) {
            assert!(!texts.iter().any(|t| t == tool), "{tool}: {texts:?}");
        }
        assert!(
            !texts
                .iter()
                .any(|t| t == &isolation_line(&HostIsolation::Blocked))
        );
        // The count, the proxy switch and its address stay in sight.
        assert!(texts.iter().any(|t| t == "2 of 2 flows"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Proxy"), "{texts:?}");
        assert!(
            texts.iter().any(|t| t == "On · 127.0.0.1:62085"),
            "{texts:?}"
        );
    }

    #[test]
    fn tools_live_under_the_filters_section() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = tools_tab(&dir);
        v.prefs.filters_open = true;
        let ctx = egui::Context::default();
        pass(&ctx, &mut v, DeviceKind::Research, vec![]);
        let (_, texts) = pass(&ctx, &mut v, DeviceKind::Research, vec![]);
        let rect = |label: &str| {
            texts
                .iter()
                .filter(|(t, _)| t == label)
                .map(|(_, r)| *r)
                .collect::<Vec<_>>()
        };
        let header = rect("Filters and tools")[0];
        let methods = rect("Methods")[0];
        let count = rect("2 of 2 flows")[0];
        // Every tool sits inside the section: under its header and the
        // grid's first row, above the count.
        // (TLS rejected is also a Status choice in the grid.)
        for tool in SECTION_TOOLS {
            let r = rect(tool);
            assert!(!r.is_empty(), "{tool}: {texts:?}");
            assert!(
                r.iter()
                    .all(|r| r.center().y > methods.center().y && r.center().y < count.center().y),
                "{tool}"
            );
        }
        assert!(header.center().y < methods.center().y);
        let note = rect(&isolation_line(&HostIsolation::Blocked));
        assert_eq!(note.len(), 1, "{texts:?}");
        // The rows' labels line up with Methods, in order: Reset filters,
        // Quick, Columns, Export, Proxy, then the notes.
        let label = |name: &str| {
            rect(name)
                .into_iter()
                .find(|r| (r.left() - methods.left()).abs() < 2.0)
                .unwrap_or_else(|| panic!("{name} in the label column: {texts:?}"))
        };
        let reset = rect("Reset filters")[0];
        let rows = ["Quick", "Columns", "Export", "Proxy"].map(|n| label(n).center().y);
        assert!(
            reset.center().y < rows[0],
            "Reset filters ends the filter grid"
        );
        assert!(rows.windows(2).all(|w| w[0] < w[1]), "{rows:?}");
        assert!(rows[3] < rect(APP_NAMES_GUESS)[0].center().y);
        assert!(rect(APP_NAMES_GUESS)[0].center().y < note[0].center().y);
        // The Columns button opens its menu, the quick filters still work.
        click_text(&mut v, DeviceKind::Research, "Errors");
        assert_eq!(v.query_text(), "-method:connect is:error");
        click_text(&mut v, DeviceKind::Research, CLEAR_FILTER);
        assert_eq!(v.query_text(), filt::DEFAULT_QUERY);
        let out = click_text(&mut v, DeviceKind::Research, "Block QUIC");
        assert!(
            matches!(
                out.as_slice(),
                [Command::Proxy(ProxyCommand::SetQuicBlock { on: true, .. })]
            ),
            "{out:?}"
        );
        // The proxy switch itself stays on the top row, before the section.
        let proxy = rect("Proxy");
        assert!(proxy.iter().any(|r| r.center().y < header.center().y));
    }

    #[test]
    fn proxy_warning_stays_visible_when_collapsed() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = tools_tab(&dir);
        v.isolation = Some(HostIsolation::Unavailable("no root".into()));
        let warning = "Host services not blocked: no root";
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == warning), "{texts:?}");
        // Shown once with the section open too.
        v.prefs.filters_open = true;
        let texts = drawn(&mut v, DeviceKind::Research);
        assert_eq!(texts.iter().filter(|t| *t == warning).count(), 1);
        // The Intercept view keeps its tools and notes in its row.
        v.set_mode(TrafficMode::Intercept);
        let texts = drawn(&mut v, DeviceKind::Research);
        for tool in ["Block QUIC", REMOVE_HSTS_LABEL, APP_NAMES_GUESS, warning] {
            assert!(texts.iter().any(|t| t == tool), "{tool}: {texts:?}");
        }
    }

    fn finding(
        kind: FindingKind,
        side: Side,
        at: aemu_core::Where,
        rule: &'static str,
    ) -> aemu_core::Finding {
        aemu_core::Finding {
            kind,
            side,
            at,
            rule,
        }
    }

    fn tip_of(list: &[aemu_core::Finding]) -> egui::text::LayoutJob {
        findings_tip(
            list,
            egui::FontId::proportional(13.0),
            egui::Color32::WHITE,
            egui::Color32::GRAY,
        )
    }

    #[test]
    fn finding_hover_says_why_for_each_kind() {
        for kind in FindingKind::ALL {
            let why = finding_explain::why(kind);
            assert!(!why.trim().is_empty(), "{kind:?} has no why");
            assert!(why.ends_with('.'), "{kind:?}: one sentence");
            assert_ne!(why, kind.advice(), "{kind:?}");
        }
        let f = finding(
            FindingKind::Cleartext,
            Side::Request,
            aemu_core::Where::Url,
            "cleartext",
        );
        let tip = tip_of(&[f]);
        assert!(tip.text.contains("Cleartext HTTP · Medium"), "{}", tip.text);
        assert!(
            tip.text
                .contains(finding_explain::why(FindingKind::Cleartext))
        );
        assert!(tip.text.contains("Seen in the URL"), "{}", tip.text);
        // The title is the one strong part.
        let strong = tip
            .sections
            .iter()
            .filter(|s| s.format.color == egui::Color32::WHITE)
            .count();
        assert_eq!(strong, 1);
        assert!(tip.wrap.max_width.is_finite(), "the tip wraps");
    }

    #[test]
    fn finding_hover_shows_detail_without_secret_values() {
        use aemu_core::Where;
        let list = vec![
            finding(
                FindingKind::CookieNoSecure,
                Side::Response,
                Where::Cookie("sid\u{202e}x".into()),
                "cookie-no-secure",
            ),
            finding(
                FindingKind::Secret,
                Side::Request,
                Where::Header("authorization".into()),
                "aws-access-key",
            ),
            finding(
                FindingKind::MissingHsts,
                Side::Response,
                Where::Missing("Strict-Transport-Security".into()),
                "missing-hsts",
            ),
            finding(
                FindingKind::TokenInUrl,
                Side::Request,
                Where::Query("y".repeat(200)),
                "token-in-url",
            ),
        ];
        let (shown, more) = finding_explain::explain(&list);
        assert_eq!(more, 0);
        let seen: Vec<&str> = shown.iter().map(|e| e.seen.as_str()).collect();
        assert!(
            seen.contains(&"Seen in the request header authorization (rule aws-access-key)"),
            "{seen:?}"
        );
        assert!(
            seen.contains(&"Seen in the response cookie sidx"),
            "{seen:?}"
        );
        assert!(
            seen.contains(&"The response has no Strict-Transport-Security header"),
            "{seen:?}"
        );
        let query = seen
            .iter()
            .find(|s| s.starts_with("Seen in the query parameter"))
            .expect("query");
        assert!(
            query.ends_with('…') && query.chars().count() < 100,
            "{query}"
        );
        // A technology says what it is and what showed it, made plain.
        let tech = finding(
            FindingKind::Technology,
            Side::Response,
            aemu_core::Where::Tech {
                category: aemu_core::TechCategory::WebServer,
                version: Some("1.2\u{202e}3".into()),
                evidence: "Server header",
            },
            "nginx",
        );
        let (tech, _) = finding_explain::explain(&[tech]);
        assert_eq!(
            tech[0].title,
            format!("{} · Info", FindingKind::Technology.title())
        );
        assert!(
            tech[0].seen.starts_with("Seen in the response: nginx 1.2"),
            "{}",
            tech[0].seen
        );
        assert!(tech[0].seen.ends_with("Server header"), "{}", tech[0].seen);
        assert!(!tech[0].seen.contains('\u{202e}'), "{}", tech[0].seen);
        // The most severe first.
        assert_eq!(shown[0].title, "Secret or personal data · High");
        // Only the mark's hover shows them in the table; the value of the
        // secret is never in a finding, so never on screen.
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        let id = begin(&s, "d", "a.test", 1);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        v.set_findings(Arc::new(FindingsSnapshot {
            epoch: 1,
            version: 1,
            by_flow: HashMap::from([(id, list.clone())]),
            tech: HashMap::new(),
            pending: 0,
        }));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("Secret or personal data · High")),
            "no tip without hover: {texts:?}"
        );
        // Selected (with the keyboard on the list): still no tip, the
        // inspector's Overview lists them.
        v.selected = BTreeSet::from([id]);
        v.focus = Some(id);
        v.nav.focused = true;
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == "Secret or personal data · High"));
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("Secret or personal data · High\n")),
            "no pinned tip: {texts:?}"
        );
        let tip = hover_texts(&mut v, "⚑")
            .into_iter()
            .find(|t| t.contains("Secret or personal data · High\n"))
            .expect("the mark's tip");
        assert!(tip.contains("(rule aws-access-key)"), "{tip}");
        assert!(!tip.contains('\u{202e}'), "{tip}");
    }

    #[test]
    fn finding_hover_caps_at_five() {
        let kinds = [
            (FindingKind::Secret, "aws-access-key"),
            (FindingKind::Cleartext, "cleartext"),
            (FindingKind::TokenInUrl, "token-in-url"),
            (FindingKind::CookieNoSecure, "cookie-no-secure"),
            (FindingKind::VerboseError, "verbose-error"),
            (FindingKind::ServerVersion, "server-version"),
            (FindingKind::MissingHsts, "missing-hsts"),
        ];
        let list: Vec<aemu_core::Finding> = kinds
            .iter()
            .map(|&(k, rule)| finding(k, Side::Response, aemu_core::Where::Body, rule))
            .collect();
        let (shown, more) = finding_explain::explain(&list);
        assert_eq!((shown.len(), more), (finding_explain::MAX_EXPLAINED, 2));
        let tip = tip_of(&list);
        assert!(
            tip.text.ends_with("… 2 more (see the Findings view)"),
            "{}",
            tip.text
        );
        // The two Info kinds are the ones left out.
        assert!(
            !tip.text.contains("Server version revealed"),
            "{}",
            tip.text
        );
        assert!(!tip.text.contains("HTML page without HSTS"), "{}", tip.text);
        assert_eq!(tip.text.matches(" · ").count(), 5, "{}", tip.text);
        // Five or fewer: no "more" line.
        assert!(!tip_of(&list[..5]).text.contains("more (see"));
    }

    /// A tab with flows to a.test and b.test on `d` and one to e.test on
    /// `e`, and findings: on a.test High, Medium, Low, Info and a
    /// Technology (Info); on b.test
    /// Low; on e.test High.
    fn badge_tab(dir: &tempfile::TempDir) -> TrafficView {
        use aemu_core::Where;
        let s = Arc::new(store(dir, 100));
        let a = begin(&s, "d", "a.test", 1);
        let b = begin(&s, "d", "b.test", 2);
        let e = begin(&s, "e", "e.test", 3);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        let f = |kind, rule| finding(kind, Side::Response, Where::Body, rule);
        v.set_findings(Arc::new(FindingsSnapshot {
            epoch: 1,
            version: 1,
            by_flow: HashMap::from([
                (
                    a,
                    vec![
                        f(FindingKind::Secret, "aws-access-key"),
                        f(FindingKind::Cleartext, "cleartext"),
                        f(FindingKind::CookieNoSecure, "cookie-no-secure"),
                        f(FindingKind::ServerVersion, "server-version"),
                    ],
                ),
                (
                    b,
                    vec![f(FindingKind::CookieNoHttpOnly, "cookie-no-httponly")],
                ),
                (e, vec![f(FindingKind::Secret, "aws-access-key")]),
            ]),
            // A technology on every flow, b.test's alone.
            tech: HashMap::from([
                (a, vec![f(FindingKind::Technology, "nginx")]),
                (b, vec![f(FindingKind::Technology, "nginx")]),
                (e, vec![f(FindingKind::Technology, "nginx")]),
            ]),
            pending: 0,
        }));
        v
    }

    #[test]
    fn findings_badge_counts_low_and_above() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = badge_tab(&dir);
        let badge = v.findings_badge("d");
        assert_eq!(
            badge,
            BadgeCount {
                high: 1,
                medium: 1,
                low: 2,
                info: 1,
                flows: 2
            },
            "Info apart, technologies and device e left out"
        );
        assert_eq!(
            badge.breakdown(),
            "1 high, 1 medium, 2 low (Info not counted)"
        );
        let texts = drawn(&mut v, DeviceKind::Research);
        let at = texts.iter().position(|t| t == "Findings").expect("tab");
        assert_eq!(
            texts.get(at + 1).map(String::as_str),
            Some("4"),
            "{texts:?}"
        );
        // Every device: one more High.
        v.set_all_devices(true);
        assert_eq!(v.findings_badge("d").total(), 5);
        // The tab's accessible name carries the count.
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        let mut v = badge_tab(&dir);
        let mut names = vec![];
        for _ in 0..2 {
            let input = table::testing::input((1400.0, 900.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", DeviceKind::Research, &mut None, &mut vec![]);
            });
            output.textures_delta.clear();
            if let Some(update) = output.platform_output.accesskit_update {
                names = update
                    .nodes
                    .iter()
                    .filter_map(|(_, n)| n.label().map(str::to_owned))
                    .collect();
            }
        }
        assert!(names.iter().any(|n| n == "Findings, 4"), "{names:?}");
    }

    #[test]
    fn technologies_filter_only_through_finding_technology() {
        use aemu_core::Where;
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        let x = begin(&s, "d", "x.test", 1);
        let y = begin(&s, "d", "y.test", 2);
        begin(&s, "d", "z.test", 3);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        let f = |kind, rule| finding(kind, Side::Response, Where::Body, rule);
        v.set_findings(Arc::new(FindingsSnapshot {
            epoch: 1,
            version: 1,
            by_flow: HashMap::from([(x, vec![f(FindingKind::Cleartext, "cleartext")])]),
            tech: HashMap::from([
                (x, vec![f(FindingKind::Technology, "nginx")]),
                (y, vec![f(FindingKind::Technology, "nginx")]),
            ]),
            pending: 0,
        }));
        let mut hosts = |q: &str| -> Vec<String> {
            v.set_query(q);
            v.visible("d")
                .into_iter()
                .map(|i| v.rows()[i].host.clone())
                .collect()
        };
        assert_eq!(hosts("finding:technology"), ["x.test", "y.test"]);
        assert_eq!(hosts("is:finding"), ["x.test"]);
        assert_eq!(hosts("-finding:technology"), ["z.test"]);
        // A flow with only a technology is not marked.
        assert!(!v.finding_tags.contains_key(&y));
        // Nor counted on the Findings tab.
        v.set_query("");
        assert_eq!(v.findings_badge("d").total(), 1);
    }

    #[test]
    fn badge_hidden_at_zero() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = badge_tab(&dir);
        // Only b.test's Low: then a filter leaving only Info.
        v.set_query("host:nothing.test");
        assert_eq!(v.findings_badge("d").total(), 0);
        let texts = drawn(&mut v, DeviceKind::Research);
        let at = texts.iter().position(|t| t == "Findings").expect("tab");
        assert_eq!(
            texts.get(at + 1).map(String::as_str),
            Some("Map"),
            "{texts:?}"
        );
        // No findings pulled: no badge either.
        let mut plain = filter_tab(&dir);
        assert_eq!(plain.findings_badge("d"), BadgeCount::default());
    }

    #[test]
    fn badge_colour_follows_highest_severity() {
        use aemu_core::Severity;
        for p in [crate::theme::DARK, crate::theme::LIGHT] {
            assert_eq!(badge_colors(Severity::High, &p), (p.bad, p.on_accent));
            assert_eq!(
                badge_colors(Severity::Medium, &p),
                (p.warn_text, p.on_accent)
            );
            assert_eq!(badge_colors(Severity::Low, &p), (p.accent, p.on_accent));
        }
        let count = |high, medium, low| BadgeCount {
            high,
            medium,
            low,
            ..Default::default()
        };
        assert_eq!(count(1, 3, 3).top(), Some(Severity::High));
        assert_eq!(count(0, 3, 3).top(), Some(Severity::Medium));
        assert_eq!(count(0, 0, 3).top(), Some(Severity::Low));
        assert_eq!(count(0, 0, 0).top(), None);
        // Drawn: the pill's fill is the High colour (dark theme).
        let dir = tempfile::tempdir().expect("dir");
        let mut v = badge_tab(&dir);
        let ctx = egui::Context::default();
        ctx.set_visuals(egui::Visuals::dark());
        let mut fills = vec![];
        for _ in 0..2 {
            let input = table::testing::input((1400.0, 900.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", DeviceKind::Research, &mut None, &mut vec![]);
            });
            output.textures_delta.clear();
            fills = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Rect(r) => Some(r.fill),
                    _ => None,
                })
                .collect();
        }
        assert!(fills.contains(&crate::theme::DARK.bad), "{fills:?}");
    }

    #[test]
    fn badge_follows_the_flows_filter() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = badge_tab(&dir);
        assert_eq!(v.findings_badge("d").total(), 4);
        v.set_query("host:b.test");
        assert_eq!(
            v.findings_badge("d"),
            BadgeCount {
                high: 0,
                medium: 0,
                low: 1,
                info: 0,
                flows: 1
            }
        );
        let texts = drawn(&mut v, DeviceKind::Research);
        let at = texts.iter().position(|t| t == "Findings").expect("tab");
        assert_eq!(
            texts.get(at + 1).map(String::as_str),
            Some("1"),
            "{texts:?}"
        );
        v.set_query("");
        assert_eq!(v.findings_badge("d").total(), 4);
    }

    #[test]
    fn badge_caps_at_999_plus() {
        assert_eq!(badge_text(0), "0");
        assert_eq!(badge_text(999), "999");
        assert_eq!(badge_text(1000), "999+");
        assert_eq!(badge_text(123_456), "999+");
        let big = BadgeCount {
            high: 0,
            medium: 600,
            low: 600,
            ..Default::default()
        };
        assert_eq!(big.text(), "999+");
        assert_eq!(big.breakdown(), "600 medium, 600 low (Info not counted)");
    }

    /// The texts drawn while the pointer rests on the row's `mark` (the
    /// lowest one drawn, so not the column title), after a few passes.
    fn hover_texts(v: &mut TrafficView, mark: &str) -> Vec<String> {
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|s| {
            s.interaction.tooltip_delay = 0.0;
            s.interaction.show_tooltips_only_when_still = false;
        });
        pass(&ctx, v, DeviceKind::Research, vec![]);
        let (_, texts) = pass(&ctx, v, DeviceKind::Research, vec![]);
        let at = texts
            .iter()
            .filter(|(t, _)| t == mark)
            .max_by(|a, b| a.1.center().y.total_cmp(&b.1.center().y))
            .unwrap_or_else(|| panic!("{mark} in {texts:?}"))
            .1
            .center();
        let mut texts = vec![];
        for _ in 0..4 {
            texts = pass(
                &ctx,
                v,
                DeviceKind::Research,
                vec![egui::Event::PointerMoved(at)],
            )
            .1;
        }
        texts.into_iter().map(|(t, _)| t).collect()
    }

    /// A tab with flows a.test (a Low finding), i.test (Info only), t.test
    /// (a technology only) and n.test (nothing).
    fn mark_tab(dir: &tempfile::TempDir) -> (TrafficView, [FlowId; 4]) {
        use aemu_core::Where;
        let s = Arc::new(store(dir, 100));
        let a = begin(&s, "d", "a.test", 1);
        let i = begin(&s, "d", "i.test", 2);
        let t = begin(&s, "d", "t.test", 3);
        let n = begin(&s, "d", "n.test", 4);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        v.pull(&s, 1);
        let f = |kind, rule| finding(kind, Side::Response, Where::Body, rule);
        v.set_findings(Arc::new(FindingsSnapshot {
            epoch: 1,
            version: 1,
            by_flow: HashMap::from([
                (a, vec![f(FindingKind::CookieNoSecure, "cookie-no-secure")]),
                (i, vec![f(FindingKind::ServerVersion, "server-version")]),
            ]),
            tech: HashMap::from([(t, vec![f(FindingKind::Technology, "nginx")])]),
            pending: 0,
        }));
        (v, [a, i, t, n])
    }

    /// The hollow circles drawn (the Info mark).
    fn hollow_circles(v: &mut TrafficView) -> usize {
        let ctx = egui::Context::default();
        let mut count = 0;
        for _ in 0..2 {
            let input = table::testing::input((1400.0, 900.0), vec![]);
            let mut output = ctx.run_ui(input, |ui| {
                v.ui(ui, "d", DeviceKind::Research, &mut None, &mut vec![]);
            });
            output.textures_delta.clear();
            count = output
                .shapes
                .iter()
                .filter(|c| {
                    matches!(&c.shape, egui::Shape::Circle(k)
                        if k.fill == egui::Color32::TRANSPARENT && k.radius <= 4.0)
                })
                .count();
        }
        count
    }

    #[test]
    fn info_only_flow_has_no_flag() {
        use aemu_core::Where;
        let info = finding(
            FindingKind::ServerVersion,
            Side::Response,
            Where::Body,
            "server-version",
        );
        assert_eq!(FindingMark::of(&[info]), FindingMark::Info);
        assert_eq!(FindingMark::of(&[]), FindingMark::None);
    }

    #[test]
    fn low_finding_flags_the_row() {
        use aemu_core::Where;
        let low = finding(
            FindingKind::CookieNoSecure,
            Side::Response,
            Where::Body,
            "cookie-no-secure",
        );
        let info = finding(
            FindingKind::ServerVersion,
            Side::Response,
            Where::Body,
            "server-version",
        );
        assert_eq!(FindingMark::of(&[info, low]), FindingMark::Flagged);
    }

    #[test]
    fn findings_column_shows_flag_for_low_and_above() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut v, _) = mark_tab(&dir);
        let texts = drawn(&mut v, DeviceKind::Research);
        // The column title and a.test's row only.
        assert_eq!(texts.iter().filter(|t| *t == "⚑").count(), 2, "{texts:?}");
        let row = v.rows()[0].clone();
        assert_eq!(
            cell_text_marked(&row, FINDINGS_COL, 34, false, FindingMark::Flagged),
            "⚑"
        );
        assert_eq!(
            cell_text_marked(&row, FINDINGS_COL, 34, false, FindingMark::Info),
            ""
        );
        assert_eq!(columns()[FINDINGS_COL].hover, Some(FINDINGS_COL_HOVER));
        assert!(FINDINGS_COL_HOVER.starts_with("Findings"));
    }

    #[test]
    fn info_only_row_shows_quiet_marker() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut v, _) = mark_tab(&dir);
        // i.test only: a technology is not a finding.
        assert_eq!(hollow_circles(&mut v), 1);
    }

    #[test]
    fn hovering_the_flag_shows_the_box() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut v, _) = mark_tab(&dir);
        let why = finding_explain::why(FindingKind::CookieNoSecure);
        let texts = hover_texts(&mut v, "⚑");
        assert!(texts.iter().any(|t| t.contains(why)), "{texts:?}");
        assert!(
            texts
                .iter()
                .any(|t| t.contains("Cookie without Secure · Low")),
            "{texts:?}"
        );
    }

    #[test]
    fn moving_away_hides_the_box() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut v, _) = mark_tab(&dir);
        let why = finding_explain::why(FindingKind::CookieNoSecure);
        let ctx = egui::Context::default();
        ctx.all_styles_mut(|s| {
            s.interaction.tooltip_delay = 0.0;
            s.interaction.show_tooltips_only_when_still = false;
        });
        pass(&ctx, &mut v, DeviceKind::Research, vec![]);
        let (_, texts) = pass(&ctx, &mut v, DeviceKind::Research, vec![]);
        let at = texts
            .iter()
            .filter(|(t, _)| t == "⚑")
            .max_by(|a, b| a.1.center().y.total_cmp(&b.1.center().y))
            .expect("mark")
            .1
            .center();
        let mut shown = false;
        for _ in 0..4 {
            let texts = pass(
                &ctx,
                &mut v,
                DeviceKind::Research,
                vec![egui::Event::PointerMoved(at)],
            )
            .1;
            shown |= texts.iter().any(|(t, _)| t.contains(why));
        }
        assert!(shown, "on the mark: the box");
        // To the next cell (Path), then off the table.
        for to in [at + vec2(60.0, 0.0), egui::pos2(5.0, 890.0)] {
            let mut texts = vec![];
            for _ in 0..3 {
                texts = pass(
                    &ctx,
                    &mut v,
                    DeviceKind::Research,
                    vec![egui::Event::PointerMoved(to)],
                )
                .1;
            }
            assert!(
                !texts.iter().any(|(t, _)| t.contains(why)),
                "{to:?}: {texts:?}"
            );
        }
    }

    #[test]
    fn path_cell_no_longer_carries_the_flag() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut v, _) = mark_tab(&dir);
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == "/x"), "{texts:?}");
        assert!(!texts.iter().any(|t| t.starts_with("⚑ ")), "{texts:?}");
        let row = v.rows()[0].clone();
        assert_eq!(path_marks(&row), "");
        let hover = cell_hover(&row, PATH_COL, 34, false).expect("hover");
        assert!(!hover.contains('⚑'), "{hover}");
    }

    #[test]
    fn findings_column_can_be_hidden_and_sorted() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut v, [a, i, t, n]) = mark_tab(&dir);
        let mut out = vec![];
        v.set_column(FINDINGS_COL, false, &mut out);
        let saved = saved_prefs(&out).and_then(|p| p.columns).expect("saved");
        assert!(!saved.iter().any(|c| c == "findings"));
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(!texts.iter().any(|t| t == "⚑"), "{texts:?}");
        assert_eq!(hollow_circles(&mut v), 0);
        v.reset_columns(&mut out);
        assert_eq!(SORT_KEYS[FINDINGS_COL], Some(SortKey::Findings));
        let order = |v: &TrafficView| -> Vec<FlowId> {
            v.visible("d").iter().map(|&k| v.rows()[k].id).collect()
        };
        v.click_sort(SortKey::Findings);
        assert_eq!(order(&v), [t, n, i, a], "least severe first, stable");
        v.click_sort(SortKey::Findings);
        assert_eq!(order(&v), [a, i, t, n], "most severe first");
    }

    #[test]
    fn findings_view_rebuilds_for_a_new_query_even_when_counters_collide() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = badge_tab(&dir);
        v.set_mode(TrafficMode::Findings);
        // The old filter: generation 10, a body search at sequence 3.
        v.set_query("host:a.test");
        v.query_gen = 10;
        v.search_asked = Some("x".into());
        v.search_seq = 3;
        let old = v.filter_key();
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t.starts_with("3 findings in 1 flow")),
            "{texts:?}"
        );
        // A new query three keystrokes on, no search any more, no new rows:
        // a sum of the counters would be the same number.
        v.set_query("host:b.test");
        v.query_gen = 13;
        v.search_asked = None;
        assert_ne!(v.filter_key(), old);
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts.iter().any(|t| t.starts_with("1 finding in 1 flow")),
            "{texts:?}"
        );
    }

    #[test]
    fn badge_matches_the_view_header() {
        let dir = tempfile::tempdir().expect("dir");
        let mut v = badge_tab(&dir);
        v.set_mode(TrafficMode::Findings);
        let check = |v: &mut TrafficView| {
            let badge = v.findings_badge("d");
            let line = super::super::findings::status_line(&[], badge, 0);
            let _ = line;
            let texts = drawn(v, DeviceKind::Research);
            let want = format!(
                "{} {} in",
                badge.total(),
                if badge.total() == 1 {
                    "finding"
                } else {
                    "findings"
                }
            );
            assert!(
                texts.iter().any(|t| t.starts_with(&want)),
                "{want} in {texts:?}"
            );
            let at = texts.iter().position(|t| t == "Findings").expect("tab");
            assert_eq!(
                texts.get(at + 1).map(String::as_str),
                Some(badge.text().as_str())
            );
        };
        check(&mut v);
        v.set_all_devices(true);
        check(&mut v);
        v.set_all_devices(false);
        v.set_query("host:b.test");
        check(&mut v);
    }
}
