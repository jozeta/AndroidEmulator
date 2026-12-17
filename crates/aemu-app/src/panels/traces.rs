//! The Frida tab's trace view: the device's recorded API call traces and
//! the open session's ("From <file>", read-only), one table of
//! [`PAGE_ROWS`] calls at a time (time, preset, API, arguments, return), a
//! filter over the API, arguments and return value, and the selected call
//! as plain text.
//!
//! Everything in a trace came from the app under test (or a file): it is
//! shown as plain text only, made plain ([`aemu_core::sanitize_line`]) and
//! cut, never formatted as markup.

use super::listnav::ListNav;
use super::table::{self, Col, Spec, mono};
use crate::widgets::{muted, truncate};
use aemu_core::{Preset, TraceEvent, TraceMeta, TraceStore, sanitize_line, trace_query};
use egui::{ComboBox, Id, Label, RichText, TextEdit, Ui, vec2};

/// Calls in one page of the table.
pub const PAGE_ROWS: usize = 500;
/// Calls read at a time while filtering.
const SCAN_CHUNK: usize = 2000;
/// Least time between two reads of a trace that is still growing.
const REFRESH_EVERY: f64 = 0.25;
/// Most characters of a cell.
const CELL_CHARS: usize = 200;
/// Most characters of one value in the detail text.
const DETAIL_CHARS: usize = 4096;
/// Longest filter, in characters.
const FILTER_CHARS: usize = 200;
/// Height of the selected call's text.
const DETAIL_HEIGHT: f32 = 140.0;

/// No trace to show yet.
pub const NO_TRACES: &str = "No traces yet. Trace an app to record its API calls here.";

/// Where traces come from (the core's [`TraceStore`]; a fake in tests).
pub trait TraceSource {
    /// The traces recorded on `device`, oldest first.
    fn traces(&self, device: &str) -> Vec<TraceMeta>;
    /// Up to `n` calls of `device`'s trace `name` from index `from`.
    fn page(&self, device: &str, name: &str, from: usize, n: usize) -> Vec<TraceEvent>;
    /// The open session's traces, in the file's order.
    fn loaded(&self) -> Vec<TraceMeta>;
    /// Up to `n` calls of the open session's trace `name` from `from`.
    fn loaded_page(&self, name: &str, from: usize, n: usize) -> Vec<TraceEvent>;
}

impl TraceSource for TraceStore {
    fn traces(&self, device: &str) -> Vec<TraceMeta> {
        TraceStore::traces(self, device)
    }
    fn page(&self, device: &str, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
        self.trace_page(device, name, from, n)
    }
    fn loaded(&self) -> Vec<TraceMeta> {
        self.loaded_traces()
    }
    fn loaded_page(&self, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
        self.loaded_trace_page(name, from, n)
    }
}

/// The trace source a window shares with the core (its `Debug` names it
/// only).
#[derive(Clone)]
pub struct SharedTraces(pub std::sync::Arc<dyn TraceSource + Send + Sync>);

impl std::fmt::Debug for SharedTraces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedTraces")
    }
}

/// Which trace the view shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceKey {
    /// Recorded on this device.
    Device(String),
    /// From the open session (read-only).
    Loaded(String),
}

/// What the rows on screen were read for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fetched {
    key: TraceKey,
    filter: String,
    page: usize,
    events: u64,
    from_file: Option<String>,
}

/// The trace view's state (kept while the panel is closed).
#[derive(Debug, Default)]
pub struct TraceView {
    pub selected: Option<TraceKey>,
    /// The filter as typed (plain substring, any case).
    pub filter: String,
    page: usize,
    /// The calls of the page shown.
    rows: Vec<TraceEvent>,
    /// The calls of the whole trace that pass the filter.
    matches: usize,
    fetched: Option<Fetched>,
    fetched_at: f64,
    nav: ListNav,
}

/// A value from the trace as one plain, cut line.
pub fn plain(text: &str, max: usize) -> String {
    sanitize_line(&truncate(text, max), false)
}

/// `HH:MM:SS.mmm` of a device time in ms since the epoch, in this
/// computer's time zone.
pub fn clock(at_ms: i64) -> String {
    let unix = at_ms.div_euclid(1000);
    let local = unix + i64::from(aemu_platform::local_offset_secs(unix));
    let t = local.rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        t / 3600,
        t % 3600 / 60,
        t % 60,
        at_ms.rem_euclid(1000)
    )
}

/// The preset names, as the UI shows them.
pub fn preset_names(presets: &[Preset]) -> String {
    presets
        .iter()
        .map(|p| p.label())
        .collect::<Vec<_>>()
        .join(", ")
}

fn calls(n: u64) -> String {
    if n == 1 {
        "1 call".to_owned()
    } else {
        format!("{n} calls")
    }
}

/// A trace's line in the list: its name and size.
fn trace_label(m: &TraceMeta) -> String {
    format!("{} · {}", plain(&m.name, 80), calls(m.events))
}

/// The arguments of a call on one line.
fn args_line(e: &TraceEvent, max: usize) -> String {
    plain(&e.args.join(", "), max)
}

/// The call as plain text, one field per line (for the detail box).
pub fn detail_text(e: &TraceEvent) -> String {
    let mut out = vec![
        format!("Time: {}", clock(e.at_ms)),
        format!("Preset: {}", e.preset.label()),
        format!("API: {}", plain(&e.api, DETAIL_CHARS)),
    ];
    if let Some(t) = e.thread {
        out.push(format!("Thread: {t}"));
    }
    if e.args.is_empty() {
        out.push("Arguments: none".to_owned());
    }
    for (i, a) in e.args.iter().enumerate() {
        out.push(format!("Argument {}: {}", i + 1, plain(a, DETAIL_CHARS)));
    }
    match &e.ret {
        Some(r) => out.push(format!("Return: {}", plain(r, DETAIL_CHARS))),
        None => out.push("Return: none".to_owned()),
    }
    out.join("\n")
}

const COLUMNS: [Col<'static>; 5] = [
    Col::new("Time", 92.0).priority(2),
    Col::new("Preset", 64.0).priority(3),
    Col::new("API", 200.0).priority(1),
    Col::fill("Arguments"),
    Col::new("Return", 110.0).priority(2),
];

impl TraceView {
    /// The calls of the page on screen (as read, before they are made
    /// plain for display).
    #[cfg(test)]
    pub fn rows(&self) -> &[TraceEvent] {
        &self.rows
    }

    /// The selected call.
    pub fn selected_row(&self) -> Option<&TraceEvent> {
        self.nav.selected.and_then(|i| self.rows.get(i))
    }

    /// Picks the trace to show: the one chosen if it still exists, else
    /// the device's newest, else the session's first.
    fn keep_selection(&mut self, device: &[TraceMeta], loaded: &[TraceMeta]) {
        let exists = match &self.selected {
            Some(TraceKey::Device(n)) => device.iter().any(|m| &m.name == n),
            Some(TraceKey::Loaded(n)) => loaded.iter().any(|m| &m.name == n),
            None => false,
        };
        if !exists {
            self.selected = device
                .last()
                .map(|m| TraceKey::Device(m.name.clone()))
                .or_else(|| loaded.first().map(|m| TraceKey::Loaded(m.name.clone())));
        }
    }

    fn meta<'a>(&self, device: &'a [TraceMeta], loaded: &'a [TraceMeta]) -> Option<&'a TraceMeta> {
        match self.selected.as_ref()? {
            TraceKey::Device(n) => device.iter().find(|m| &m.name == n),
            TraceKey::Loaded(n) => loaded.iter().find(|m| &m.name == n),
        }
    }

    /// Reads the page again when the trace, the filter or the page changed,
    /// or (at most every [`REFRESH_EVERY`]) when the trace grew. Returns
    /// whether a read is still due (the caller asks for a pass).
    fn refresh(
        &mut self,
        source: &dyn TraceSource,
        device: &str,
        meta: &TraceMeta,
        now: f64,
    ) -> bool {
        let Some(key) = self.selected.clone() else {
            return false;
        };
        let want = Fetched {
            key: key.clone(),
            filter: self.filter.trim().to_owned(),
            page: self.page,
            events: meta.events,
            from_file: meta.from_file.clone(),
        };
        if self.fetched.as_ref() == Some(&want) {
            return false;
        }
        let same_view = self
            .fetched
            .as_ref()
            .is_some_and(|f| f.key == want.key && f.filter == want.filter && f.page == want.page);
        if same_view && now - self.fetched_at < REFRESH_EVERY {
            return true;
        }
        let read = |from: usize, n: usize| match &key {
            TraceKey::Device(name) => source.page(device, name, from, n),
            TraceKey::Loaded(name) => source.loaded_page(name, from, n),
        };
        if want.filter.is_empty() {
            self.rows = read(self.page * PAGE_ROWS, PAGE_ROWS);
            self.matches = usize::try_from(meta.events).unwrap_or(usize::MAX);
        } else {
            let skip = self.page * PAGE_ROWS;
            let mut rows = Vec::new();
            let mut found = 0usize;
            let mut from = 0usize;
            loop {
                let chunk = read(from, SCAN_CHUNK);
                if chunk.is_empty() {
                    break;
                }
                from += chunk.len();
                for e in chunk {
                    if trace_query(&e, &want.filter) {
                        if found >= skip && rows.len() < PAGE_ROWS {
                            rows.push(e);
                        }
                        found += 1;
                    }
                }
                if from >= aemu_core::MAX_TRACE_EVENTS {
                    break;
                }
            }
            self.rows = rows;
            self.matches = found;
        }
        if !same_view {
            self.nav = ListNav::default();
        }
        if self.nav.selected.is_some_and(|i| i >= self.rows.len()) {
            self.nav.selected = None;
        }
        self.fetched = Some(want);
        self.fetched_at = now;
        // A page past the end (the filter narrowed it): back to the last.
        let pages = self.matches.div_ceil(PAGE_ROWS).max(1);
        if self.page >= pages {
            self.page = pages - 1;
            return true;
        }
        false
    }

    /// The view: the trace choice, the filter, the table, the pages and the
    /// selected call. `device` is the window's device.
    pub fn ui(&mut self, ui: &mut Ui, id: &str, source: &dyn TraceSource, now: f64) {
        let device_traces = source.traces(id);
        let loaded = source.loaded();
        self.keep_selection(&device_traces, &loaded);
        let Some(meta) = self.meta(&device_traces, &loaded).cloned() else {
            self.rows.clear();
            self.fetched = None;
            muted(ui, NO_TRACES);
            return;
        };
        self.chooser(ui, id, &device_traces, &loaded, &meta);
        self.meta_line(ui, &meta);
        ui.horizontal(|ui| {
            let hint = "Filter: API, arguments or return value";
            let edit = TextEdit::singleline(&mut self.filter)
                .hint_text(hint)
                .char_limit(FILTER_CHARS)
                .desired_width(ui.available_width().min(360.0));
            if ui.add(edit).changed() {
                self.page = 0;
            }
        });
        if self.refresh(source, id, &meta, now) {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_secs_f64(REFRESH_EVERY));
        }
        self.table(ui, id);
        self.pager(ui);
        if let Some(e) = self.selected_row().cloned() {
            ui.add_space(4.0);
            crate::dialogs::license_box(ui, &detail_text(&e), "frida-trace-detail", DETAIL_HEIGHT);
        }
    }

    /// The list of traces: this device's, newest first, then the open
    /// session's under "From <file>".
    fn chooser(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: &[TraceMeta],
        loaded: &[TraceMeta],
        meta: &TraceMeta,
    ) {
        let mut chosen = None;
        ComboBox::from_id_salt(("frida-trace-choice", id))
            .selected_text(trace_label(meta))
            .width(ui.available_width().min(360.0))
            .show_ui(ui, |ui| {
                for m in device.iter().rev() {
                    let key = TraceKey::Device(m.name.clone());
                    if ui
                        .selectable_label(self.selected.as_ref() == Some(&key), trace_label(m))
                        .clicked()
                    {
                        chosen = Some(key);
                    }
                }
                let mut group: Option<&str> = None;
                for m in loaded {
                    let file = m.from_file.as_deref().unwrap_or("a saved session");
                    if group != Some(file) {
                        if group.is_some() || !device.is_empty() {
                            ui.separator();
                        }
                        ui.label(RichText::new(from_file(file)).strong());
                        group = Some(file);
                    }
                    let key = TraceKey::Loaded(m.name.clone());
                    if ui
                        .selectable_label(self.selected.as_ref() == Some(&key), trace_label(m))
                        .clicked()
                    {
                        chosen = Some(key);
                    }
                }
            });
        if let Some(key) = chosen {
            self.selected = Some(key);
            self.page = 0;
        }
    }

    /// What the chosen trace is: its app and presets, its size, and for a
    /// loaded one the file it came from.
    fn meta_line(&self, ui: &mut Ui, m: &TraceMeta) {
        let mut text = format!(
            "{} · {} · {}",
            plain(&m.package, 120),
            preset_names(&m.presets),
            calls(m.events)
        );
        if m.dropped > 0 {
            text.push_str(&format!(" · {} not kept", m.dropped));
        }
        muted(ui, text);
        if let Some(file) = &m.from_file {
            let mut line = format!("{} (read-only)", from_file(file));
            if let Some(origin) = &m.origin {
                line.push_str(&format!(", saved from {}", plain(origin, 120)));
            }
            ui.add(Label::new(RichText::new(line).strong()).truncate());
        }
    }

    fn table(&mut self, ui: &mut Ui, id: &str) {
        let fit = table::fit(ui, &COLUMNS);
        let spec = Spec {
            id: Id::unique(("frida-trace-table", id)),
            columns: &COLUMNS,
            fit: &fit,
            sort: None,
            rows: self.rows.len(),
            keyboard: false,
            scroll_top: false,
            scroll_bottom: false,
            scroll_row: None,
        };
        let below = 32.0
            + if self.selected_row().is_some() {
                DETAIL_HEIGHT + 30.0
            } else {
                0.0
            };
        let height = (ui.available_height() - below).max(120.0);
        let rows = &self.rows;
        let mut nav = std::mem::take(&mut self.nav);
        let out = ui
            .allocate_ui(vec2(ui.available_width(), height), |ui| {
                table::show_with_hover(
                    ui,
                    &spec,
                    &mut nav,
                    |ui, row, col| {
                        let Some(e) = rows.get(row) else {
                            return;
                        };
                        let text = match col {
                            0 => clock(e.at_ms),
                            1 => e.preset.label().to_owned(),
                            2 => plain(&e.api, CELL_CHARS),
                            3 => args_line(e, CELL_CHARS),
                            _ => e
                                .ret
                                .as_deref()
                                .map(|r| plain(r, CELL_CHARS))
                                .unwrap_or_default(),
                        };
                        ui.add(Label::new(mono(text)).truncate());
                    },
                    |row, col| {
                        let e = rows.get(row)?;
                        match col {
                            2 => Some(plain(&e.api, 1000)),
                            3 if !e.args.is_empty() => Some(args_line(e, 2000)),
                            4 => e.ret.as_deref().map(|r| plain(r, 2000)),
                            _ => None,
                        }
                    },
                )
            })
            .inner;
        if let Some((row, _)) = out.clicked {
            nav.selected = Some(row);
        }
        // The device screen keeps the keyboard.
        nav.release();
        self.nav = nav;
    }

    /// Which calls show, and the way to the other pages.
    fn pager(&mut self, ui: &mut Ui) {
        let total = self.matches;
        let filtered = !self.filter.trim().is_empty();
        ui.horizontal(|ui| {
            let text = if total == 0 {
                if filtered {
                    "No calls match the filter".to_owned()
                } else {
                    "No calls yet".to_owned()
                }
            } else {
                let first = self.page * PAGE_ROWS + 1;
                let last = (first + self.rows.len()).saturating_sub(1).max(first);
                let what = if filtered { "matching calls" } else { "calls" };
                format!("{first}–{last} of {total} {what}")
            };
            muted(ui, text);
            if total > PAGE_ROWS {
                let pages = total.div_ceil(PAGE_ROWS);
                if ui
                    .add_enabled(self.page > 0, egui::Button::new("Previous"))
                    .clicked()
                {
                    self.page -= 1;
                }
                if ui
                    .add_enabled(self.page + 1 < pages, egui::Button::new("Next"))
                    .clicked()
                {
                    self.page += 1;
                }
            }
        });
    }
}

/// "From <file>" for a session's traces.
pub fn from_file(file: &str) -> String {
    format!("From {}", plain(file, 120))
}

#[cfg(test)]
pub mod testing {
    //! A trace source in memory, for the tab's tests.

    use super::TraceSource;
    use aemu_core::{TraceEvent, TraceMeta};
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct FakeTraces {
        /// `(meta, calls)` of the device's traces.
        pub device: Mutex<Vec<(TraceMeta, Vec<TraceEvent>)>>,
        pub loaded: Mutex<Vec<(TraceMeta, Vec<TraceEvent>)>>,
    }

    fn page(
        list: &[(TraceMeta, Vec<TraceEvent>)],
        name: &str,
        from: usize,
        n: usize,
    ) -> Vec<TraceEvent> {
        list.iter()
            .find(|(m, _)| m.name == name)
            .map(|(_, e)| e.iter().skip(from).take(n).cloned().collect())
            .unwrap_or_default()
    }

    impl TraceSource for FakeTraces {
        fn traces(&self, device: &str) -> Vec<TraceMeta> {
            self.device
                .lock()
                .unwrap()
                .iter()
                .filter(|(m, _)| m.device == device)
                .map(|(m, _)| m.clone())
                .collect()
        }
        fn page(&self, _device: &str, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
            page(&self.device.lock().unwrap(), name, from, n)
        }
        fn loaded(&self) -> Vec<TraceMeta> {
            self.loaded
                .lock()
                .unwrap()
                .iter()
                .map(|(m, _)| m.clone())
                .collect()
        }
        fn loaded_page(&self, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
            page(&self.loaded.lock().unwrap(), name, from, n)
        }
    }

    pub fn meta(device: &str, name: &str, events: usize, from_file: Option<&str>) -> TraceMeta {
        TraceMeta {
            name: name.into(),
            device: device.into(),
            package: "com.example.app".into(),
            presets: vec![aemu_core::Preset::Crypto, aemu_core::Preset::Network],
            started: aemu_core::OffsetDateTime::UNIX_EPOCH,
            events: events as u64,
            dropped: 0,
            from_file: from_file.map(str::to_owned),
            origin: None,
        }
    }

    pub fn call(api: &str, args: &[&str], ret: Option<&str>) -> TraceEvent {
        TraceEvent {
            at_ms: 1_797_494_887_123,
            preset: aemu_core::Preset::Network,
            api: api.into(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            ret: ret.map(str::to_owned),
            thread: Some(7),
        }
    }

    impl FakeTraces {
        pub fn with_device(name: &str, calls: Vec<TraceEvent>) -> FakeTraces {
            let f = FakeTraces::default();
            f.device
                .lock()
                .unwrap()
                .push((meta("d", name, calls.len(), None), calls));
            f
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::testing as input;
    use super::testing::*;
    use super::*;

    fn texts(output: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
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

    fn pass(
        ctx: &egui::Context,
        v: &mut TraceView,
        src: &FakeTraces,
        events: Vec<egui::Event>,
        now: f64,
    ) -> Vec<(String, egui::Rect)> {
        let mut output = ctx.run_ui(input::input((900.0, 900.0), events), |ui| {
            v.ui(ui, "d", src, now);
        });
        output.textures_delta.clear();
        texts(&output)
    }

    fn click(
        ctx: &egui::Context,
        v: &mut TraceView,
        src: &FakeTraces,
        label: &str,
        now: f64,
    ) -> Vec<(String, egui::Rect)> {
        let shown = pass(ctx, v, src, vec![], now);
        let at = shown
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {shown:?}"))
            .1
            .center();
        let [down, up] = input::click_at(at);
        pass(ctx, v, src, down, now);
        pass(ctx, v, src, up, now);
        pass(ctx, v, src, vec![], now)
    }

    #[test]
    fn trace_table_values_are_sanitized() {
        let src = FakeTraces::with_device(
            "t1",
            vec![call(
                "javax.crypto.Cipher.init\u{1b}[2J",
                &["key\u{202e}gpj.exe", "\u{0}nul", "<b>bold</b>"],
                Some("ret\u{1b}]8;;x"),
            )],
        );
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        let shown = {
            let _ = shown;
            pass(&ctx, &mut v, &src, vec![], 1.0)
        };
        let all: Vec<&str> = shown.iter().map(|(t, _)| t.as_str()).collect();
        assert!(
            all.iter()
                .any(|t| t.contains("javax.crypto.Cipher.init␛[2J")),
            "{all:?}"
        );
        // Markup stays text.
        assert!(all.iter().any(|t| t.contains("<b>bold</b>")), "{all:?}");
        for t in &all {
            assert!(
                !t.contains('\u{1b}') && !t.contains('\u{202e}') && !t.contains('\u{0}'),
                "{t:?}"
            );
        }
        // The selected call's text is plain too.
        let api = "javax.crypto.Cipher.init␛[2J";
        let shown = click(&ctx, &mut v, &src, api, 1.0);
        assert!(v.selected_row().is_some());
        let detail = detail_text(v.selected_row().unwrap());
        assert!(detail.contains("Argument 1: keygpj.exe"), "{detail}");
        assert!(detail.contains("Return: ret␛]8;;x"), "{detail}");
        assert!(shown.iter().any(|(t, _)| t == &detail), "{shown:?}");
        for (t, _) in &shown {
            assert!(!t.contains('\u{1b}') && !t.contains('\u{202e}'), "{t:?}");
        }
    }

    #[test]
    fn trace_filter_matches_args() {
        let src = FakeTraces::with_device(
            "t1",
            vec![
                call("okhttp3.Call.execute", &["https://api.test/LOGIN"], None),
                call("java.io.File.<init>", &["/data/x"], None),
                call(
                    "android.content.Intent.<init>",
                    &["login-activity"],
                    Some("ok"),
                ),
            ],
        );
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        pass(&ctx, &mut v, &src, vec![], 1.0);
        assert_eq!(v.rows().len(), 3);
        v.filter = "login".into();
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        let apis: Vec<&str> = v.rows().iter().map(|e| e.api.as_str()).collect();
        assert_eq!(
            apis,
            ["okhttp3.Call.execute", "android.content.Intent.<init>"]
        );
        assert!(
            shown.iter().any(|(t, _)| t == "1–2 of 2 matching calls"),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|(t, _)| t == "java.io.File.<init>"));
        // The return value counts too; no match says so.
        v.filter = "OK".into();
        pass(&ctx, &mut v, &src, vec![], 1.0);
        let apis: Vec<&str> = v.rows().iter().map(|e| e.api.as_str()).collect();
        assert_eq!(
            apis,
            ["okhttp3.Call.execute", "android.content.Intent.<init>"]
        );
        v.filter = "nothing-like-this".into();
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert!(v.rows().is_empty());
        assert!(shown.iter().any(|(t, _)| t == "No calls match the filter"));
    }

    #[test]
    fn loaded_traces_show_under_from_file() {
        let src = FakeTraces::default();
        src.loaded.lock().unwrap().push((
            meta(
                "Other_Phone",
                "com-lab-network-20261217-101010",
                1,
                Some("lab.aemutraffic"),
            ),
            vec![call("okhttp3.Call.execute", &["https://lab.test/"], None)],
        ));
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        // Whatever device the file names, its traces show here.
        pass(&ctx, &mut v, &src, vec![], 1.0);
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert_eq!(
            v.selected,
            Some(TraceKey::Loaded("com-lab-network-20261217-101010".into()))
        );
        assert!(
            shown
                .iter()
                .any(|(t, _)| t == "From lab.aemutraffic (read-only)"),
            "{shown:?}"
        );
        assert_eq!(v.rows().len(), 1);
        // With a trace of the device too, the list groups them: the
        // device's first, the session's under "From <file>".
        src.device
            .lock()
            .unwrap()
            .push((meta("d", "com-app-crypto-20261217-090000", 0, None), vec![]));
        let label = "com-lab-network-20261217-101010 · 1 call";
        let shown = click(&ctx, &mut v, &src, label, 1.0);
        let at = |text: &str| {
            shown
                .iter()
                .find(|(t, _)| t == text)
                .unwrap_or_else(|| panic!("{text} in {shown:?}"))
                .1
                .center()
                .y
        };
        let heading = at("From lab.aemutraffic");
        assert!(at("com-app-crypto-20261217-090000 · 0 calls") < heading);
        // (The closed list shows the chosen one; the open one lists it again.)
        assert!(
            shown
                .iter()
                .filter(|(t, _)| t == label)
                .any(|(_, r)| r.center().y > heading),
            "{shown:?}"
        );
        // Close session: the loaded traces go, and the device's shows.
        src.loaded.lock().unwrap().clear();
        let ctx = egui::Context::default();
        let shown = pass(&ctx, &mut v, &src, vec![], 2.0);
        assert_eq!(
            v.selected,
            Some(TraceKey::Device("com-app-crypto-20261217-090000".into()))
        );
        assert!(
            !shown.iter().any(|(t, _)| t.starts_with("From ")),
            "{shown:?}"
        );
    }

    #[test]
    fn pages_hold_500_calls_and_a_growing_trace_is_read_again() {
        let calls: Vec<TraceEvent> = (0..1200)
            .map(|i| call(&format!("a.B.m{i}"), &[], None))
            .collect();
        let src = FakeTraces::with_device("t1", calls);
        let ctx = egui::Context::default();
        let mut v = TraceView::default();
        let shown = pass(&ctx, &mut v, &src, vec![], 1.0);
        assert_eq!(v.rows().len(), PAGE_ROWS);
        assert!(
            shown.iter().any(|(t, _)| t == "1–500 of 1200 calls"),
            "{shown:?}"
        );
        let shown = click(&ctx, &mut v, &src, "Next", 1.0);
        assert_eq!(v.rows().first().map(|e| e.api.as_str()), Some("a.B.m500"));
        assert!(
            shown.iter().any(|(t, _)| t == "501–1000 of 1200 calls"),
            "{shown:?}"
        );
        // More calls arrive: read again, but not more often than allowed.
        {
            let mut d = src.device.lock().unwrap();
            d[0].1.push(call("a.B.new", &[], None));
            d[0].0.events += 1;
        }
        let shown = pass(&ctx, &mut v, &src, vec![], 1.1);
        assert!(shown.iter().any(|(t, _)| t == "501–1000 of 1200 calls"));
        let shown = pass(&ctx, &mut v, &src, vec![], 1.5);
        assert!(
            shown.iter().any(|(t, _)| t == "501–1000 of 1201 calls"),
            "{shown:?}"
        );
    }
}
