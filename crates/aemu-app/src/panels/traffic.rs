//! The Traffic tab: this device's proxy switch with its port, the QUIC
//! switch, the filter and the table of recorded flows (pulled from the
//! core's flow store as they change), and the Raw capture section.
//!
//! Every flow field came from device or network traffic and is untrusted:
//! it is cut, made plain by `sanitize_line` and drawn as a plain label only.

use super::capture::CaptureView;
use super::listnav::ListNav;
use super::table::{self, Col, Spec, mono};
use super::{focus_ring, list_background};
use crate::model::{Availability, format_bytes};
use crate::widgets::{self, MessageKind, muted, truncate};
use aemu_core::{
    Command, DeviceKind, Event, FlowId, FlowQuery, FlowState, FlowStore, FlowSummary,
    HostIsolation, MAX_QUERY_CHARS, ProxyCommand, QUIC_NEEDS_ROOT, QueryError, SortKey,
    sanitize_line, sort_flows, tls_rejected_label,
};
use egui::{Button, Id, Label, Modifiers, RichText, TextEdit, Ui, vec2};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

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
            nav: ListNav::default(),
            capture: CaptureView::new(),
            proxy: ProxyStatus::default(),
            isolation: None,
            notice: None,
            running: false,
            api: 0,
            system_trusted: false,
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
    }

    /// A core event about the traffic or the captures (each window gets
    /// every one; `device` is this window's device).
    pub fn on_event(&mut self, device: &str, event: &Event) {
        match event {
            Event::SessionLoaded { file, .. } => {
                self.session = Some(sanitize_line(&truncate(file, 120), false));
            }
            Event::Captures { .. } | Event::CaptureSummary { .. } | Event::CaptureFailed { .. } => {
                self.capture.on_event(device, event);
            }
            _ => {}
        }
    }

    /// The tab.
    pub fn ui(&mut self, ui: &mut Ui, id: &str, kind: DeviceKind, out: &mut Vec<Command>) {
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
        }
        self.switches(ui, id, kind, out);
        self.filter_bar(ui, read_only, out);
        let shown = self.shown(id);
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
        // The Raw capture section keeps the bottom of the tab.
        let header = ui.spacing().interact_size.y + ui.spacing().item_spacing.y + 6.0;
        let bottom = if self.capture_open {
            (ui.available_height() * 0.45).clamp(header, 340.0)
        } else {
            header
        };
        let table_height = (ui.available_height() - bottom).max(60.0);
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
        self.capture_section(ui, id, out);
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
        if let Some(file) = &self.session {
            muted(ui, format!("Showing the saved session {file} (read-only)"));
        }
    }

    /// The filter, its problems, the quick filters, the scope and Clear.
    fn filter_bar(&mut self, ui: &mut Ui, read_only: bool, out: &mut Vec<Command>) {
        let mut text = self.query_text.clone();
        let edited = ui
            .add(
                TextEdit::singleline(&mut text)
                    .hint_text(QUERY_HINT)
                    .char_limit(MAX_QUERY_CHARS)
                    .desired_width(ui.available_width().max(120.0)),
            )
            .changed();
        if edited {
            self.set_query(&text);
        }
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
        let t = ui
            .allocate_ui(vec2(ui.available_width(), height), |ui| {
                table::show_with_hover(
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
                )
            })
            .inner;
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
        let mut output = ctx.run_ui(input, |ui| v.ui(ui, "d", kind, &mut out));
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
