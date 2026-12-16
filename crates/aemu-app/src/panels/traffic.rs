//! The Traffic tab: this device's proxy switch with its port, the QUIC
//! switch, the filter and the table of recorded flows (pulled from the
//! core's flow store as they change), the inspector of the focused flow,
//! the exports (Copy as cURL, HAR, sessions) and the Raw capture section.
//!
//! Every flow field came from device or network traffic and is untrusted:
//! it is cut, made plain by `sanitize_line` and drawn as a plain label only.

use super::capture::CaptureView;
use super::certs::{CertSection, DeviceFacts};
use super::inspector::{
    CRED_FOUND, CRED_UNCHECKED, CredAction, CredChoice, CredDialog, GONE, Inspector, QUIC_LABEL,
};
use super::listnav::ListNav;
use super::table::{self, Col, Spec, mono};
use super::{focus_ring, list_background};
use crate::model::{Availability, format_bytes};
use crate::pickers::Pick;
use crate::widgets::{self, MessageKind, muted, truncate};
use aemu_core::{
    BodyForm, CREDENTIALS_LEFT_OUT, Command, CredentialCheck, CredentialMode, DECODE_FAILED,
    DeviceKind, Event, FlowId, FlowQuery, FlowState, FlowStore, FlowSummary, HAR_EXPORT_FAILED,
    HarCredentials, HostIsolation, MAX_CURL_BODY, MAX_QUERY_CHARS, ProxyCommand, QUIC_NEEDS_ROOT,
    QueryError, SAVED_HAR, SAVED_HAR_LEFT_OUT, SAVED_SESSION, SESSION_OPEN_FAILED,
    SESSION_SAVE_FAILED, Side, SortKey, Transport, UserError, flows_credential_check, has_secret,
    sanitize_line, sort_flows, tls_rejected_label, to_curl_checked,
};
use egui::{Button, Id, Label, Modifiers, RichText, TextEdit, Ui, vec2};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};

/// Under the switches on a Play Store device (the App column is always
/// `unknown` there).
pub const APP_NAMES_PLAY: &str = "App names need root (Research devices)";
/// Under the switches on a Research device.
pub const APP_NAMES_GUESS: &str = "App names are a best guess from the device's connection table";
/// Clear while a saved session is shown.
pub const SESSION_NO_CLEAR: &str = "This is a saved session; close it to clear live traffic";
/// Clear with nothing recorded.
pub const NOTHING_TO_CLEAR: &str = "No traffic recorded";
/// The proxy switch of a device that isn't running.
pub const NOT_RUNNING: &str = "Start the device to use the proxy";
/// The proxy switch while a switch is under way.
pub const PROXY_WAIT: &str = "Switching the proxy…";
/// The QUIC switch while the proxy is off.
pub const QUIC_PROXY_OFF: &str = "Turn the proxy on first";
/// Export HAR… with no flow shown.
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
    /// The status an `Event::ProxyState` carries (`None` for other events).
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
        // An export's or decode's error belongs to that control, not to the
        // proxy switch.
        let error = error.as_ref().filter(|e| !is_action_error(e)).map(|e| {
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

/// The app a plain `package:` token of the query names (quotes taken off).
pub fn package_in_query(text: &str) -> Option<String> {
    aemu_core::query_tokens(text)
        .iter()
        .filter(|t| is_package_token(t))
        .map(|t| t[8..].replace('"', ""))
        .find(|v| !v.is_empty())
}

/// The query with its plain `package:` tokens replaced by one for
/// `package` (quoted when it holds spaces), or removed for `None`; the
/// other tokens are kept as typed.
pub fn set_package_query(text: &str, package: Option<&str>) -> String {
    let mut parts: Vec<String> = aemu_core::query_tokens(text)
        .into_iter()
        .filter(|t| !is_package_token(t))
        .collect();
    if let Some(p) = package {
        let p = p.replace('"', "");
        if p.is_empty() || p.chars().any(char::is_whitespace) {
            parts.push(format!("package:\"{p}\""));
        } else {
            parts.push(format!("package:{p}"));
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
        DeviceKind::PlayStore => Err(APP_NAMES_PLAY),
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
fn error_line(e: &UserError) -> String {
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

/// The traffic table's columns, in [`SORT_KEYS`] order. The highest
/// priority number goes first when the panel is narrow: Device, Proto,
/// Type, Req and Res before the rest.
pub fn columns() -> [Col<'static>; 12] {
    [
        Col::new("Time", 92.0)
            .priority(3)
            .hover("When the request started (local time)"),
        Col::new("Device", 100.0).priority(9),
        Col::new("App (inferred)", 140.0)
            .priority(2)
            .hover("The app that probably opened the connection: a best guess, never certain"),
        Col::new("Method", 64.0).priority(1),
        Col::new("Host", 160.0).priority(1),
        Col::fill("Path"),
        Col::new("Status", 70.0).priority(1),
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
pub const SORT_KEYS: [Option<SortKey>; 12] = [
    Some(SortKey::Time),
    Some(SortKey::Device),
    Some(SortKey::Package),
    Some(SortKey::Method),
    Some(SortKey::Host),
    Some(SortKey::Path),
    Some(SortKey::Status),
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

/// Whether the QUIC switch can be used.
pub fn quic_availability(kind: DeviceKind, running: bool, proxy_on: bool) -> Availability {
    if !running {
        Err(NOT_RUNNING)
    } else if kind == DeviceKind::PlayStore {
        Err(QUIC_NEEDS_ROOT)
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

/// The Status column of a flow; a TLS-rejected flow's label is chosen from
/// the device's current certificate status.
pub fn status_text(s: &FlowSummary, api: u32, system_trusted: bool) -> String {
    match (&s.state, s.status) {
        (FlowState::TlsRejected, _) => tls_rejected_label(api, system_trusted).to_string(),
        (FlowState::Error(_), _) => "Error".to_string(),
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

/// The text of column `col` (in [`columns`] order) for one flow.
pub fn cell_text(s: &FlowSummary, col: usize, api: u32, system_trusted: bool) -> String {
    match col {
        0 => clock(s),
        1 => plain(&s.device),
        2 => plain(s.package_label()),
        3 => plain(&s.method),
        4 => plain(&s.host),
        5 => plain(&s.path),
        6 => status_text(s, api, system_trusted),
        7 => s.content_type.as_deref().map(plain).unwrap_or_default(),
        8 if s.transport == Transport::Udp => QUIC_LABEL.to_string(),
        8 => s
            .protocol
            .map(|p| p.label().to_string())
            .unwrap_or_default(),
        9 => format_bytes(s.req_size),
        10 => format_bytes(s.res_size),
        11 => duration(s.duration_ms),
        _ => String::new(),
    }
}

/// The hover text of a cell, where the cell may be cut or says more.
fn cell_hover(s: &FlowSummary, col: usize, api: u32, system_trusted: bool) -> Option<String> {
    let long = |t: &str| sanitize_line(&truncate(t, HOVER_CHARS), false);
    match col {
        2 => Some(format!(
            "{} (inferred: a best guess)",
            long(s.package_label())
        )),
        4 => Some(long(&s.host)),
        5 => Some(long(&s.url())),
        6 => match &s.state {
            FlowState::Error(e) => Some(long(e)),
            FlowState::TlsRejected => Some(tls_rejected_label(api, system_trusted).to_string()),
            _ => None,
        },
        7 => s.content_type.as_deref().map(long),
        _ => None,
    }
}

/// The table order cache: which rows, for which view of them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShownKey {
    version: u64,
    query: String,
    sort: (SortKey, bool),
    all_devices: bool,
    device: String,
}

/// An export or session action sent to the core (after its picker).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    Har,
    SaveSession,
    OpenSession,
}

/// An entry of a row's context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowAction {
    CopyUrl,
    CopyCurl,
    ExportHar,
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
    query: FlowQuery,
    errors: Vec<QueryError>,
    /// The sort key and whether descending.
    sort: (SortKey, bool),
    /// Show every device's flows, not only this device's.
    all_devices: bool,
    selected: BTreeSet<FlowId>,
    focus: Option<FlowId>,
    /// The table scrolls to new rows (until the user scrolls up).
    follow: bool,
    /// Where a Shift-click range starts.
    anchor: Option<FlowId>,
    /// A pull happened since the view was made or reset.
    pulled: bool,
    /// Bumped whenever `rows` changes.
    version: u64,
    /// Rows were added since the table was last drawn.
    new_rows: bool,
    /// The scroll offset of the last pass.
    last_offset: f32,
    /// The rows in table order, and for which view.
    shown: Option<(ShownKey, Vec<usize>)>,
    /// The flows the tab shows (live or a saved session) and their epoch.
    source: Option<(Arc<FlowStore>, u64)>,
    /// A proxy switch was asked for and not answered yet.
    pending: bool,
    /// The saved session shown, if any (its file name, plain text).
    session: Option<String>,
    /// Clear was clicked: waiting for the confirmation.
    confirm_clear: bool,
    /// The Raw capture section is open.
    capture_open: bool,
    /// The inspector of the focused flow.
    pub inspector: Inspector,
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
    /// The device's API level (for the TLS-rejected label).
    pub api: u32,
    /// The device trusts its certificate as a system CA.
    pub system_trusted: bool,
    /// The Certificate section (and the warning over the table).
    pub cert: CertSection,
}

impl Default for TrafficView {
    fn default() -> Self {
        TrafficView {
            rows: Vec::new(),
            next_seq: 0,
            store_epoch: 0,
            flow_epoch: 0,
            query_text: String::new(),
            query: FlowQuery::default(),
            errors: Vec::new(),
            sort: (SortKey::Time, false),
            all_devices: false,
            selected: BTreeSet::new(),
            focus: None,
            follow: true,
            anchor: None,
            pulled: false,
            version: 0,
            new_rows: false,
            last_offset: 0.0,
            shown: None,
            source: None,
            pending: false,
            session: None,
            confirm_clear: false,
            capture_open: false,
            inspector: Inspector::default(),
            pick: None,
            copy: None,
            #[cfg(test)]
            copied: None,
            dialog: None,
            checking: None,
            awaiting: None,
            action: None,
            split: 0.45,
            nav: ListNav::default(),
            capture: CaptureView::new(),
            proxy: ProxyStatus::default(),
            isolation: None,
            notice: None,
            running: false,
            api: 0,
            system_trusted: false,
            cert: CertSection::default(),
        }
    }
}

impl TrafficView {
    /// Forgets every row (another store, or the store was cleared).
    fn reset_rows(&mut self) {
        self.rows.clear();
        self.next_seq = 0;
        self.selected.clear();
        self.focus = None;
        self.anchor = None;
        self.nav.restore(BTreeSet::new(), None, None);
        self.follow = true;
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
        let picked: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let r = &self.rows[i];
                (self.all_devices || r.device == device) && self.query.matches(r)
            })
            .collect();
        if self.sort == (SortKey::Time, false) && self.in_time_order(&picked) {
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

    pub fn set_query(&mut self, text: &str) {
        if text == self.query_text {
            return;
        }
        let (query, errors) = FlowQuery::parse(text);
        self.query_text = text.to_string();
        self.query = query;
        self.errors = errors;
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

    /// Adds `token` to the query, or takes it out when it is there.
    fn toggle_token(&mut self, token: &str) {
        let words: Vec<&str> = self.query_text.split_whitespace().collect();
        let text = if words.contains(&token) {
            words
                .into_iter()
                .filter(|w| *w != token)
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            let mut words = words;
            words.push(token);
            words.join(" ")
        };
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

    pub fn set_all_devices(&mut self, all: bool) {
        self.all_devices = all;
    }

    /// Whether the table follows new rows.
    #[cfg(test)]
    pub fn follow(&self) -> bool {
        self.follow
    }

    /// Whether the table scrolls to the newest row in this pass: new rows
    /// came, the table follows them, and the newest are at the bottom.
    pub fn scroll_to_end(&self) -> bool {
        self.new_rows && self.follow && self.sort == (SortKey::Time, false)
    }

    /// The table was drawn at scroll `offset` with a view `view` high and
    /// contents `content` high: at the bottom it follows new rows; scrolled
    /// up by the user it stops.
    pub fn scrolled(&mut self, offset: f32, view: f32, content: f32) {
        let end = (content - view).max(0.0);
        if offset >= end - 1.0 {
            self.follow = true;
        } else if offset < self.last_offset - 0.5 {
            self.follow = false;
        }
        self.last_offset = offset;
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

    /// The core answered a proxy switch (or the proxy changed).
    pub fn set_proxy(&mut self, status: ProxyStatus) {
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
        self.nav.release();
        self.confirm_clear = false;
        self.cert.device_stopped();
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
            Event::Captures { .. } | Event::CaptureSummary { .. } | Event::CaptureFailed { .. } => {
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
        match package_in_query(&self.query_text) {
            Some(p) => format!("{} (inferred)", sanitize_line(&truncate(&p, 60), false)),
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
                            let on = current.as_deref() == value;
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
            }
            Err(why) => {
                response.on_disabled_hover_text(why);
            }
        }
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
    /// characters (they would act in a terminal).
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
        let made = |mode| to_curl_checked(&d, body.as_deref(), mode, &has_secret);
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
        if !read_only {
            self.session = None;
        } else {
            self.session_banner(ui, out);
        }
        self.switches(ui, id, kind, out);
        let facts = self.cert_facts(kind);
        self.cert.warning_line(ui, id, facts, out);
        self.filter_bar(ui, id, kind, read_only, out);
        let shown = self.shown(id);
        self.export_bar(ui, &shown);
        self.dialog_ui(ui);
        let cols = columns();
        let fit = table::fit(ui, &cols);
        let count = format!("{} of {} flows", shown.len(), self.rows.len());
        let count = if dropped > 0 {
            format!("{count} · {dropped} oldest dropped")
        } else {
            count
        };
        let sort_col = SORT_KEYS
            .iter()
            .position(|k| *k == Some(self.sort.0))
            .unwrap_or(0);
        let count = match table::hidden_sort_hint(&cols, &fit.visible, sort_col) {
            Some(hint) => format!("{count} · {hint}"),
            None => count,
        };
        muted(ui, count);
        ui.add_space(2.0);
        // The Certificate and Raw capture sections keep the bottom of the
        // tab.
        let header = ui.spacing().interact_size.y + ui.spacing().item_spacing.y + 6.0;
        let cert_room = if self.cert.open {
            (ui.available_height() * 0.4).clamp(header, 320.0)
        } else {
            header
        };
        let bottom = cert_room
            + if self.capture_open {
                (ui.available_height() * 0.45).clamp(header, 340.0)
            } else {
                header
            };
        let room = (ui.available_height() - bottom).max(60.0);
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
            self.table(ui, id, &shown, &cols, &fit, sort_col, table_height);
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
                ui.allocate_ui(vec2(ui.available_width(), height), |ui| {
                    if self.focus.is_none() {
                        muted(ui, SELECT_A_REQUEST);
                    } else {
                        self.inspector.ui(ui, id, store, api, trusted, out);
                    }
                    ui.allocate_space(ui.available_size());
                });
            }
        }
        self.cert_section(ui, id, facts, cert_room, out);
        self.capture_section(ui, id, out);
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
    fn export_bar(&mut self, ui: &mut Ui, shown: &[usize]) {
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
                            self.pick = Some(Pick::SaveSession {
                                epoch: store.version().0,
                            });
                        }
                    }
                }
                Err(why) => {
                    response.on_disabled_hover_text(why);
                }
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
    fn switches(&mut self, ui: &mut Ui, id: &str, kind: DeviceKind, out: &mut Vec<Command>) {
        let p = crate::theme::palette_of(ui);
        ui.horizontal_wrapped(|ui| {
            let available = proxy_availability(self.running, self.pending);
            let response = ui.add_enabled(
                available.is_ok(),
                Button::selectable(self.proxy.on, "Proxy"),
            );
            match available {
                Ok(()) => {
                    let response = response.on_hover_text(if self.proxy.on {
                        "Take this device off the proxy"
                    } else {
                        "Send this device's HTTP and HTTPS traffic through the app's proxy"
                    });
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
            let blocked = self.proxy.quic_blocked == Some(true);
            let available = quic_availability(kind, self.running, self.proxy.on);
            let response = ui.add_enabled(
                available.is_ok(),
                Button::selectable(blocked, "Block QUIC"),
            );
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
        });
        muted(ui, app_names_note(kind));
        if let Some(state) = &self.isolation {
            muted(ui, isolation_line(state));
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
    fn filter_bar(
        &mut self,
        ui: &mut Ui,
        id: &str,
        kind: DeviceKind,
        read_only: bool,
        out: &mut Vec<Command>,
    ) {
        ui.horizontal(|ui| {
            self.app_filter(ui, id, kind);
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
                self.set_query(&text);
            }
            super::logquery_bar::info_icon(ui, &traffic_help_text());
        });
        if let Some(line) = self.query_error_line() {
            let color = crate::theme::palette_of(ui).bad_text;
            ui.label(RichText::new(line).color(color).small());
        }
        ui.horizontal_wrapped(|ui| {
            for (label, token, hover) in [
                (
                    "Errors",
                    "is:error",
                    "Flows that failed in the proxy or upstream",
                ),
                (
                    "TLS rejected",
                    "is:tls-rejected",
                    "Connections whose app refused the proxy's certificate",
                ),
            ] {
                let on = self.query_text.split_whitespace().any(|w| w == token);
                if ui
                    .add(Button::selectable(on, label))
                    .on_hover_text(hover)
                    .clicked()
                {
                    self.toggle_token(token);
                }
            }
            let clear = ui
                .add_enabled(!self.query_text.is_empty(), Button::new("×"))
                .on_hover_text("Clear the filter")
                .on_disabled_hover_text("Clear the filter (nothing is filtered)");
            if clear.clicked() {
                self.set_query("");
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
            if widgets::action_button(ui, "Clear", available) {
                self.confirm_clear = true;
            }
        });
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

    #[allow(clippy::too_many_arguments)]
    fn table(
        &mut self,
        ui: &mut Ui,
        id: &str,
        shown: &[usize],
        cols: &[Col<'static>; 12],
        fit: &table::Fit,
        sort_col: usize,
        height: f32,
    ) {
        let total = shown.len();
        self.restore_nav(shown);
        let before = (self.nav.selected, self.nav.selection().clone());
        ui.input_mut(|i| self.nav.take_keys(i, total, 12));
        if (self.nav.selected, self.nav.selection().clone()) != before {
            self.take_nav(shown);
        }
        let spec = Spec {
            id: Id::unique(("traffic-table", id)),
            columns: cols,
            fit,
            sort: Some((sort_col, self.sort.1)),
            rows: total,
            keyboard: self.nav.focused,
            scroll_top: false,
            scroll_bottom: self.scroll_to_end(),
        };
        let (rows, api, trusted) = (&self.rows, self.api, self.system_trusted);
        let p = crate::theme::palette_of(ui);
        let mut picked: Option<(RowAction, usize)> = None;
        let mut menu = |ui: &mut Ui, row: usize| {
            for (action, label) in [
                (RowAction::CopyUrl, "Copy URL"),
                (RowAction::CopyCurl, "Copy as cURL (bash/zsh)"),
                (RowAction::ExportHar, "Export selected as HAR…"),
            ] {
                if ui.button(label).clicked() {
                    picked = Some((action, row));
                    ui.close();
                }
            }
        };
        let t = ui
            .allocate_ui(vec2(ui.available_width(), height), |ui| {
                table::show_with_menu(
                    ui,
                    &spec,
                    &mut self.nav,
                    |ui, row, col| {
                        let Some(s) = shown.get(row).map(|&i| &rows[i]) else {
                            return;
                        };
                        let text = cell_text(s, col, api, trusted);
                        let rich = match col {
                            0 | 9 | 10 | 11 => mono(text),
                            2 if s.package.as_deref().is_none_or(|p| p == "unknown") => {
                                RichText::new(text).color(p.muted)
                            }
                            6 if matches!(s.state, FlowState::Error(_)) => {
                                RichText::new(text).color(p.bad_text)
                            }
                            6 if s.state == FlowState::TlsRejected => {
                                RichText::new(text).color(p.warn_text)
                            }
                            _ => RichText::new(text),
                        };
                        ui.add(Label::new(rich).truncate());
                    },
                    |row, col| {
                        let s = shown.get(row).map(|&i| &rows[i])?;
                        cell_hover(s, col, api, trusted)
                    },
                    Some(&mut menu),
                )
            })
            .inner;
        if let Some((action, row)) = picked
            && let Some(&i) = shown.get(row)
        {
            let id = self.rows[i].id;
            match action {
                RowAction::CopyUrl => self.copy_url(id),
                RowAction::CopyCurl => self.copy_curl(id),
                RowAction::ExportHar => {
                    // The selection when the row is in it, else the row.
                    if self.selected.contains(&id) {
                        self.export_selected(Some(ui.ctx().clone()));
                    } else {
                        self.export_har(vec![id], Some(ui.ctx().clone()));
                    }
                }
            }
        }
        if let Some(i) = t.header_clicked
            && let Some(Some(key)) = SORT_KEYS.get(i)
        {
            self.click_sort(*key);
        }
        if let Some((row, mods)) = t.clicked {
            self.click_row(shown, row, mods);
        }
        let stride = table::row_stride(ui);
        self.scrolled(self.nav.offset, self.nav.view, total as f32 * stride);
        self.drawn();
        focus_ring(ui, t.rect, self.nav.focused);
    }

    /// The Certificate section over the Raw capture section, in at most
    /// `room` points (it scrolls when open and taller).
    fn cert_section(
        &mut self,
        ui: &mut Ui,
        id: &str,
        facts: DeviceFacts,
        room: f32,
        out: &mut Vec<Command>,
    ) {
        ui.add_space(4.0);
        let height = (room - 4.0).max(ui.spacing().interact_size.y);
        ui.allocate_ui(vec2(ui.available_width(), height), |ui| {
            egui::ScrollArea::vertical()
                .id_salt(("traffic-cert", id))
                .max_height(height)
                .auto_shrink([false, true])
                .show(ui, |ui| self.cert.section(ui, id, facts, out));
        });
    }

    /// The Raw capture section at the bottom of the tab.
    fn capture_section(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let open = self.capture_open;
            let mut toggle = table::disclosure(ui, open);
            toggle |= ui
                .add(Label::new(RichText::new("Raw capture").strong()).sense(egui::Sense::click()))
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked();
            if !open {
                muted(ui, "Packets from boot, read from a capture file");
            }
            if toggle {
                self.capture_open = !open;
            }
        });
        if self.capture_open {
            egui::ScrollArea::vertical()
                .id_salt(("traffic-capture", id))
                .auto_shrink([false, false])
                .show(ui, |ui| self.capture.ui(ui, id, out));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use aemu_core::{
        FlowState, NewFlow, OffsetDateTime, Protocol, ProxyCommand, QUIC_NEEDS_ROOT, StoreLimits,
        Transport,
    };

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

    #[test]
    fn follow_scrolls_to_new_rows_until_the_user_scrolls_up() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir, 100);
        begin(&s, "d", "a.test", 1);
        let mut v = TrafficView::default();
        assert!(v.follow(), "on from the start");
        v.pull(&s, 1);
        assert!(v.scroll_to_end());
        v.scrolled(0.0, 100.0, 20.0);
        v.drawn();
        assert!(!v.scroll_to_end(), "nothing new");
        // At the bottom of a long list; new rows come and are followed.
        v.scrolled(400.0, 100.0, 500.0);
        begin(&s, "d", "b.test", 2);
        v.pull(&s, 1);
        assert!(v.scroll_to_end());
        v.scrolled(400.0, 100.0, 520.0);
        assert!(v.follow(), "the list grew under the view: still following");
        v.scrolled(420.0, 100.0, 520.0);
        v.drawn();
        // The user scrolls up: new rows no longer move the list.
        v.scrolled(200.0, 100.0, 520.0);
        assert!(!v.follow());
        begin(&s, "d", "c.test", 3);
        v.pull(&s, 1);
        assert!(!v.scroll_to_end());
        v.drawn();
        // Back at the bottom: following again.
        v.scrolled(440.0, 100.0, 540.0);
        assert!(v.follow());
        begin(&s, "d", "d.test", 4);
        v.pull(&s, 1);
        assert!(v.scroll_to_end());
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
        assert_eq!(status_text(&by_host("fail.test"), 37, true), "Error");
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
    fn play_device_shows_the_app_name_reason_without_hover() {
        assert_eq!(app_names_note(DeviceKind::PlayStore), APP_NAMES_PLAY);
        assert_eq!(app_names_note(DeviceKind::Research), APP_NAMES_GUESS);
        let mut v = TrafficView::default();
        let texts = drawn(&mut v, DeviceKind::PlayStore);
        assert!(texts.iter().any(|t| t == APP_NAMES_PLAY), "{texts:?}");
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(texts.iter().any(|t| t == APP_NAMES_GUESS), "{texts:?}");
        // The App column says that it is inferred in its title.
        assert_eq!(columns()[2].title, "App (inferred)");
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
            quic_availability(DeviceKind::PlayStore, true, true),
            Err(QUIC_NEEDS_ROOT)
        );
        assert_eq!(
            quic_availability(DeviceKind::Research, true, false),
            Err(QUIC_PROXY_OFF)
        );
        assert_eq!(
            quic_availability(DeviceKind::Research, false, false),
            Err(NOT_RUNNING)
        );
        assert_eq!(quic_availability(DeviceKind::Research, true, true), Ok(()));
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
    fn clear_asks_first_and_is_off_on_a_saved_session() {
        assert_eq!(clear_availability(true, false), Err(SESSION_NO_CLEAR));
        assert_eq!(clear_availability(false, true), Err(NOTHING_TO_CLEAR));
        assert_eq!(clear_availability(false, false), Ok(()));
        let dir = tempfile::tempdir().expect("dir");
        let s = Arc::new(store(&dir, 100));
        begin(&s, "d", "a.test", 1);
        let mut v = TrafficView::default();
        v.set_source(Arc::clone(&s), 1);
        // The first click only asks.
        assert!(click_text(&mut v, DeviceKind::Research, "Clear").is_empty());
        let texts = drawn(&mut v, DeviceKind::Research);
        assert!(
            texts
                .iter()
                .any(|t| t == "Clear the recorded traffic of every device?"),
            "{texts:?}"
        );
        // The confirmation's Clear is drawn after the bar's: the last one.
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
            "host:a -package:y status:4xx package:com.b"
        );
        assert_eq!(
            set_package_query("package:old host:a", Some("com.b")),
            "host:a package:com.b"
        );
        assert_eq!(set_package_query("host:a package:com.b", None), "host:a");
        assert_eq!(
            set_package_query("type:\"text/html\" PACKAGE:x", None),
            "type:\"text/html\""
        );
        assert_eq!(set_package_query("", Some("a b")), "package:\"a b\"");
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
        assert_eq!(v.query_text, "host:three package:unknown");
        assert_eq!(hosts(&v, "a"), ["three.test"]);
        v.pick_app(None);
        assert_eq!(v.query_text, "host:three");
        // A typed token shows in the combo.
        v.set_query("package:com.typed");
        assert_eq!(v.app_shown(), "com.typed (inferred)");
        v.set_query("");
        assert_eq!(v.app_shown(), ALL_APPS);
        assert_eq!(
            app_filter_availability(DeviceKind::PlayStore),
            Err(APP_NAMES_PLAY)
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
                "Time",
                "Device",
                "App (inferred)",
                "Method",
                "Host",
                "Path",
                "Status",
                "Type",
                "Proto",
                "Req",
                "Res",
                "Duration"
            ]
        );
        let wide = table::fitting_columns(&cols, 5000.0, 10.0);
        assert_eq!(wide.visible.len(), 12);
        // Narrower: Device, Type, Proto, Req and Res go before the others.
        let first_five: BTreeSet<usize> = (0..12)
            .filter(|&i| {
                let mut w = 5000.0;
                loop {
                    let fit = table::fitting_columns(&cols, w, 10.0);
                    if fit.visible.len() <= 7 {
                        return !fit.visible.contains(&i);
                    }
                    w -= 10.0;
                }
            })
            .collect();
        assert_eq!(first_five, BTreeSet::from([1, 7, 8, 9, 10]));
    }
}
