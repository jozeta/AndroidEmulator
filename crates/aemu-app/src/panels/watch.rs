//! The Frida tab's watched calls (F8, D8.3, D8.5, D8.7, §8.1).
//!
//! A watch run's calls are pulled from the core's memory-only store
//! (`CoreHandle::watch_calls`, through [`InspectSource`]) after each
//! `InspectUpdate::Watched`. The core keeps an ended run's calls until the
//! run leaves its run list, so a pull just after the end still gets the
//! last batch. The view keeps the rows it pulled, in memory only, for as
//! long as the tab lists the run (and drops them on a device stop and with
//! the window). Nothing here is logged, saved, put in `ui_state` or a
//! workspace, or exported; `Debug` shows counts and lengths only.
//!
//! Values are shown in full, always: secret-rule matches get the secret
//! look and are never hidden (no "Show secret text" here), and Highlights
//! mark the values (the phone's text) only. A call leaves the screen only
//! through the user's own "Copy call" of one row; there is no Save,
//! Export or Copy all.

use super::marks::TextMarks;
use super::traces::plain;
use crate::widgets::muted;
use aemu_core::{
    ClassListing, DumpMeta, DumpRow, Highlighter, OLDER_CALLS_REMOVED, RunId, WATCH_CALLS_KEPT,
    WATCH_DEVICE_BYTES, WatchCall, WatchMeta, WatchOutcome,
};
use egui::{Label, RichText, ScrollArea, Ui};
use std::collections::VecDeque;
use std::sync::Arc;

/// A row's button that puts that call, with its full values, on the
/// clipboard.
pub const COPY_CALL_LABEL: &str = "Copy call";
/// Calls shown per page.
pub const PAGE_ROWS: usize = 50;
/// Calls asked for at once, and the most pages one pull asks for (more
/// than the core keeps per run).
const PULL_PAGE: usize = 1_000;
const MAX_PULLS: usize = 8;
/// Watch runs whose rows are kept (the tab lists at most 12 runs).
const MAX_KEPT_RUNS: usize = 12;
/// Most characters of a method key or a thread name in a row.
const NAME_CHARS: usize = 300;

/// Where the views read the core's memory-only inspection stores (the
/// core's [`aemu_core::InspectProbe`]; a fake in tests).
pub trait InspectSource {
    /// `package`'s last class listing on `device`.
    fn class_listing(&self, device: &str, package: &str) -> Option<ClassListing>;
    /// Up to `n` of run `run`'s calls from call number `from` on, and its
    /// state.
    fn watch_calls(
        &self,
        device: &str,
        run: RunId,
        from: u64,
        n: usize,
    ) -> (Vec<WatchCall>, WatchMeta);
    /// DEX dump run `run`'s rows and counts (memory only).
    fn dumps(&self, device: &str, run: RunId) -> (Vec<DumpRow>, DumpMeta);
    /// Memory search run `run`'s result (memory only), once it ended.
    fn memory_hits(&self, device: &str, run: RunId) -> Option<aemu_core::MemorySearch>;
    /// Keystore run `run`'s result (memory only), once its listing came.
    fn keystore(&self, _device: &str, _run: RunId) -> Option<aemu_core::KeystoreRead> {
        None
    }
}

impl InspectSource for aemu_core::InspectProbe {
    fn class_listing(&self, device: &str, package: &str) -> Option<ClassListing> {
        aemu_core::InspectProbe::class_listing(self, device, package)
    }

    fn watch_calls(
        &self,
        device: &str,
        run: RunId,
        from: u64,
        n: usize,
    ) -> (Vec<WatchCall>, WatchMeta) {
        aemu_core::InspectProbe::watch_calls(self, device, run, from, n)
    }

    fn dumps(&self, device: &str, run: RunId) -> (Vec<DumpRow>, DumpMeta) {
        (
            aemu_core::InspectProbe::dumps(self, device, run),
            aemu_core::InspectProbe::dump_meta(self, device, run),
        )
    }

    fn memory_hits(&self, device: &str, run: RunId) -> Option<aemu_core::MemorySearch> {
        aemu_core::InspectProbe::memory_hits(self, device, run)
    }

    fn keystore(&self, device: &str, run: RunId) -> Option<aemu_core::KeystoreRead> {
        aemu_core::InspectProbe::keystore(self, device, run)
    }
}

/// The inspection source a window shares with the core (its `Debug` names
/// it only).
#[derive(Clone)]
pub struct SharedInspect(pub Arc<dyn InspectSource + Send + Sync>);

impl std::fmt::Debug for SharedInspect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedInspect")
    }
}

/// `HH:MM:SS.mmm` (24-hour) of a call's host time, in this computer's
/// time zone.
pub fn call_time(at_ms: i64) -> String {
    aemu_core::output_clock(at_ms)
}

/// Device text made plain without cutting it (a value is shown in full;
/// the core already made it plain, so this changes nothing there).
pub fn shown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut piece = String::new();
    for (n, c) in text.chars().enumerate() {
        if n > 0 && n % aemu_core::LINE_LIMIT == 0 {
            out.push_str(&aemu_core::sanitize_line(&piece, false));
            piece.clear();
        }
        piece.push(c);
    }
    out.push_str(&aemu_core::sanitize_line(&piece, false));
    out
}

/// One call as plain text with its full values, for "Copy call": the time,
/// the method and thread, each argument, the outcome and the backtrace,
/// one per line.
pub fn call_text(call: &WatchCall) -> String {
    let mut lines = vec![format!(
        "{} {} (thread {})",
        call_time(call.at_ms),
        shown(&call.method),
        shown(&call.thread)
    )];
    for (i, a) in call.args.iter().enumerate() {
        lines.push(format!("arg {i}: {}", shown(a.as_str())));
    }
    lines.push(outcome_line(&call.ret));
    for f in &call.backtrace {
        lines.push(format!("  at {}", shown(f)));
    }
    lines.join("\n")
}

fn outcome_line(ret: &WatchOutcome) -> String {
    match ret {
        WatchOutcome::Returned(v) => format!("returned: {}", shown(v.as_str())),
        WatchOutcome::Threw(v) => format!("threw: {}", shown(v.as_str())),
        WatchOutcome::Void => "returned (void)".to_owned(),
    }
}

/// One watch run's rows, as pulled.
struct RunRows {
    run: RunId,
    package: String,
    calls: VecDeque<WatchCall>,
    /// The next call number to ask the core for.
    next: u64,
    /// The core's last state of the run (kept after the run ends).
    meta: WatchMeta,
    /// Calls the view itself removed (its caps) or the core removed
    /// before they were pulled.
    removed: bool,
    /// The core kept new calls since the last pull.
    dirty: bool,
    bytes: usize,
}

/// The watched calls of a device window's watch runs, kept as pulled.
#[derive(Default)]
pub struct WatchView {
    runs: Vec<RunRows>,
    /// The run shown (the newest watched one when `None` or gone).
    shown: Option<RunId>,
    /// The page shown, from the oldest (`None`: the newest page, which
    /// follows new calls).
    page: Option<usize>,
    marks: TextMarks,
}

impl std::fmt::Debug for WatchView {
    /// Counts only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchView")
            .field("runs", &self.runs.len())
            .field(
                "calls",
                &self.runs.iter().map(|r| r.calls.len()).sum::<usize>(),
            )
            .field("page", &self.page)
            .finish()
    }
}

/// A call's cost in the view's byte cap: its text and key.
fn cost(call: &WatchCall) -> usize {
    call.kept_bytes() + call.method.len()
}

impl WatchView {
    /// Watch run `run` in `package` kept new calls: pulled at the next
    /// [`WatchView::pull`].
    pub fn watched(&mut self, run: RunId, package: &str) {
        if let Some(r) = self.runs.iter_mut().find(|r| r.run == run) {
            r.dirty = true;
            return;
        }
        if self.runs.len() >= MAX_KEPT_RUNS {
            self.runs.remove(0);
        }
        self.runs.push(RunRows {
            run,
            package: package.to_owned(),
            calls: VecDeque::new(),
            next: 0,
            meta: WatchMeta::default(),
            removed: false,
            dirty: true,
            bytes: 0,
        });
    }

    /// Pulls the new calls of every run that kept some, then keeps the
    /// view within the core's caps (the last [`WATCH_CALLS_KEPT`] calls a
    /// run, [`WATCH_DEVICE_BYTES`] in all; the oldest go first).
    pub fn pull(&mut self, device: &str, src: &dyn InspectSource) {
        for r in self.runs.iter_mut().filter(|r| r.dirty) {
            r.dirty = false;
            for _ in 0..MAX_PULLS {
                let (calls, meta) = src.watch_calls(device, r.run, r.next, PULL_PAGE);
                // An ended run's state is gone from the core: the last one
                // seen stays.
                if meta.total >= r.next && meta != WatchMeta::default() {
                    if meta.first > r.next {
                        r.removed = true;
                        r.next = meta.first;
                    }
                    r.meta = meta;
                }
                if calls.is_empty() {
                    break;
                }
                r.next = r.next.saturating_add(calls.len() as u64);
                for c in calls {
                    r.bytes += cost(&c);
                    r.calls.push_back(c);
                }
                while r.calls.len() > WATCH_CALLS_KEPT {
                    if let Some(c) = r.calls.pop_front() {
                        r.bytes -= cost(&c);
                        r.removed = true;
                    }
                }
            }
        }
        // The byte cap over every run: the oldest run's oldest calls first.
        let mut total: usize = self.runs.iter().map(|r| r.bytes).sum();
        for r in &mut self.runs {
            while total > WATCH_DEVICE_BYTES {
                let Some(c) = r.calls.pop_front() else {
                    break;
                };
                let n = cost(&c);
                r.bytes -= n;
                total -= n;
                r.removed = true;
            }
        }
    }

    /// Keeps the rows of the runs `listed` says the tab still lists.
    pub fn retain(&mut self, listed: impl Fn(RunId) -> bool) {
        self.runs.retain(|r| listed(r.run));
        if self.shown.is_some_and(|s| !listed(s)) {
            self.shown = None;
            self.page = None;
        }
    }

    /// Forgets every row (the device stopped).
    pub fn clear(&mut self) {
        self.runs.clear();
        self.shown = None;
        self.page = None;
    }

    /// Shows run `run`'s calls.
    pub fn show(&mut self, run: RunId) {
        if self.shown != Some(run) {
            self.shown = Some(run);
            self.page = None;
        }
    }

    /// Run `run`'s kept rows (tests).
    #[cfg(test)]
    pub fn calls(&self, run: RunId) -> usize {
        self.runs
            .iter()
            .find(|r| r.run == run)
            .map_or(0, |r| r.calls.len())
    }

    /// The rows of the run asked for ("Calls" or the picker), else of the
    /// newest one; `None` when the run asked for has none (another run's
    /// rows are never shown in its place).
    fn shown_index(&self) -> Option<usize> {
        match self.shown {
            Some(s) => self.runs.iter().position(|r| r.run == s),
            None => self.runs.len().checked_sub(1),
        }
    }

    /// The calls of the run shown, a page at a time, each with its values
    /// in full and its "Copy call".
    pub fn ui(&mut self, ui: &mut Ui, hl: &Highlighter) {
        if self.runs.is_empty() && self.shown.is_none() {
            muted(
                ui,
                "No watched calls yet. Tick methods above and click Watch ticked methods.",
            );
            return;
        }
        let at = self.shown_index();
        if self.runs.len() > 1 || (at.is_none() && !self.runs.is_empty()) {
            let mut chosen = None;
            let current = at.and_then(|i| self.runs.get(i)).map(|r| r.run);
            let selected = match (at.and_then(|i| self.runs.get(i)), self.shown) {
                (Some(r), _) => run_name(r),
                (None, Some(s)) => format!("Run {}", s.0),
                (None, None) => String::new(),
            };
            egui::ComboBox::from_id_salt("frida-watch-run")
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    for r in self.runs.iter().rev() {
                        if ui
                            .selectable_label(Some(r.run) == current, run_name(r))
                            .clicked()
                        {
                            chosen = Some(r.run);
                        }
                    }
                });
            if let Some(run) = chosen {
                self.show(run);
            }
        }
        let Some(at) = self.shown_index() else {
            if let Some(s) = self.shown {
                muted(ui, format!("No calls from run {} yet.", s.0));
            }
            return;
        };
        let r = &self.runs[at];
        let p = crate::theme::palette_of(ui);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(plain(&r.package, NAME_CHARS)).strong());
            muted(ui, calls_count(r.calls.len()));
            if r.meta.dropped > 0 {
                ui.label(RichText::new(format!("dropped {}", r.meta.dropped)).color(p.warn_text));
            }
        });
        if r.meta.dropped > 0 {
            super::menu::small_note(
                ui,
                "Calls over the rate or size limits, or lost on the way, were not kept.",
            );
        }
        if r.removed || r.meta.removed_older {
            ui.label(RichText::new(OLDER_CALLS_REMOVED).color(p.warn_text));
        }
        if !r.meta.hooked.is_empty() {
            super::menu::small_note(ui, &keys_line("Hooked: ", &r.meta.hooked));
        }
        if !r.meta.missing.is_empty() {
            super::menu::small_note(ui, &keys_line("Not found: ", &r.meta.missing));
        }
        let pages = r.calls.len().div_ceil(PAGE_ROWS).max(1);
        let page = self.page.map_or(pages - 1, |p| p.min(pages - 1));
        if pages > 1 {
            let mut to = None;
            ui.horizontal(|ui| {
                // Shown only where there is a page to go to (never a
                // disabled button without its reason).
                if page > 0 && ui.button("Older").clicked() {
                    to = Some(page - 1);
                }
                if page + 1 < pages && ui.button("Newer").clicked() {
                    to = Some(page + 1);
                }
                let from = page * PAGE_ROWS;
                let until = (from + PAGE_ROWS).min(r.calls.len());
                muted(
                    ui,
                    format!("Calls {}–{} of {}", from + 1, until, r.calls.len()),
                );
            });
            if let Some(to) = to {
                // The newest page follows new calls.
                self.page = (to + 1 < pages).then_some(to);
            }
        }
        let r = &self.runs[at];
        let marks = &mut self.marks;
        let from = page * PAGE_ROWS;
        ScrollArea::vertical()
            .id_salt(("frida-watch-rows", r.run.0))
            .max_height(480.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for call in r.calls.iter().skip(from).take(PAGE_ROWS) {
                    call_row(ui, call, hl, marks);
                    ui.separator();
                }
            });
    }
}

fn run_name(r: &RunRows) -> String {
    format!("Run {} · {}", r.run.0, plain(&r.package, NAME_CHARS))
}

fn calls_count(n: usize) -> String {
    if n == 1 {
        "1 call".to_owned()
    } else {
        format!("{n} calls")
    }
}

/// A hooked or missing list: the first keys, plain, and how many more.
fn keys_line(label: &str, keys: &[String]) -> String {
    const SHOWN: usize = 20;
    let mut line = format!(
        "{label}{}",
        keys.iter()
            .take(SHOWN)
            .map(|k| plain(k, NAME_CHARS))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if keys.len() > SHOWN {
        line.push_str(&format!(" … {} more", keys.len() - SHOWN));
    }
    line
}

/// One call: its time, method and thread, each value in full (its
/// secrets in the secret look, its highlight words marked), the backtrace
/// and "Copy call".
fn call_row(ui: &mut Ui, call: &WatchCall, hl: &Highlighter, marks: &mut TextMarks) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(call_time(call.at_ms)).monospace());
        ui.add(Label::new(RichText::new(plain(&call.method, NAME_CHARS)).monospace()).wrap());
        muted(ui, format!("thread {}", plain(&call.thread, NAME_CHARS)));
        if ui
            .button(COPY_CALL_LABEL)
            .on_hover_text("Copies this call with its full values")
            .clicked()
        {
            ui.ctx().copy_text(call_text(call));
        }
    });
    for (i, a) in call.args.iter().enumerate() {
        value_line(ui, &format!("arg {i}"), a.as_str(), hl, marks);
    }
    match &call.ret {
        WatchOutcome::Returned(v) => value_line(ui, "returned", v.as_str(), hl, marks),
        WatchOutcome::Threw(v) => value_line(ui, "threw", v.as_str(), hl, marks),
        WatchOutcome::Void => muted(ui, "returned (void)"),
    }
    for f in &call.backtrace {
        super::menu::small_note(ui, &format!("at {}", plain(f, NAME_CHARS)));
    }
}

/// Our label, then the device's value as its own text (only the value is
/// marked).
fn value_line(ui: &mut Ui, label: &str, value: &str, hl: &Highlighter, marks: &mut TextMarks) {
    ui.horizontal_wrapped(|ui| {
        muted(ui, label);
        let text = super::marks::revealed_text(ui, &shown(value), hl, marks, true);
        ui.add(Label::new(text).wrap());
    });
}

#[cfg(test)]
pub mod testing {
    //! A fake of the core's inspection stores.

    use super::*;
    use aemu_core::WatchValue;
    use std::sync::Mutex;

    /// Listings by package, and each run's calls numbered from 0.
    #[derive(Default)]
    pub struct FakeInspect {
        listings: Vec<(String, ClassListing)>,
        calls: Mutex<Vec<(RunId, Vec<WatchCall>, WatchMeta)>>,
        dumps: Mutex<Vec<(RunId, Vec<DumpRow>, DumpMeta)>>,
        memory: Mutex<Vec<(RunId, aemu_core::MemorySearch)>>,
    }

    impl FakeInspect {
        pub fn with_listing(mut self, package: &str, listing: ClassListing) -> FakeInspect {
            self.listings.push((package.to_owned(), listing));
            self
        }

        /// Run `run` kept `calls` more.
        pub fn add(&self, run: RunId, calls: Vec<WatchCall>) {
            let mut all = self.calls.lock().unwrap();
            match all.iter_mut().find(|(r, _, _)| *r == run) {
                Some((_, c, m)) => {
                    m.total += calls.len() as u64;
                    c.extend(calls);
                }
                None => {
                    let meta = WatchMeta {
                        total: calls.len() as u64,
                        ..WatchMeta::default()
                    };
                    all.push((run, calls, meta));
                }
            }
        }

        /// The run left the core's run list: the core dropped its calls
        /// (an ended run keeps them until then).
        pub fn forget(&self, run: RunId) {
            self.calls.lock().unwrap().retain(|(r, _, _)| *r != run);
            self.dumps.lock().unwrap().retain(|(r, _, _)| *r != run);
            self.memory.lock().unwrap().retain(|(r, _)| *r != run);
        }

        /// Memory search run `run` ended with `result`.
        pub fn set_memory(&self, run: RunId, result: aemu_core::MemorySearch) {
            let mut all = self.memory.lock().unwrap();
            all.retain(|(r, _)| *r != run);
            all.push((run, result));
        }

        /// DEX dump run `run`'s list is now `rows` with `meta`.
        pub fn set_dumps(&self, run: RunId, rows: Vec<DumpRow>, meta: DumpMeta) {
            let mut all = self.dumps.lock().unwrap();
            all.retain(|(r, _, _)| *r != run);
            all.push((run, rows, meta));
        }
    }

    impl InspectSource for FakeInspect {
        fn class_listing(&self, _device: &str, package: &str) -> Option<ClassListing> {
            self.listings
                .iter()
                .find(|(p, _)| p == package)
                .map(|(_, l)| l.clone())
        }

        fn watch_calls(
            &self,
            _device: &str,
            run: RunId,
            from: u64,
            n: usize,
        ) -> (Vec<WatchCall>, WatchMeta) {
            let all = self.calls.lock().unwrap();
            let Some((_, calls, meta)) = all.iter().find(|(r, _, _)| *r == run) else {
                return (Vec::new(), WatchMeta::default());
            };
            let mut meta = meta.clone();
            meta.first = meta.total - calls.len() as u64;
            let skip = from.saturating_sub(meta.first) as usize;
            (calls.iter().skip(skip).take(n).cloned().collect(), meta)
        }

        fn dumps(&self, _device: &str, run: RunId) -> (Vec<DumpRow>, DumpMeta) {
            self.dumps
                .lock()
                .unwrap()
                .iter()
                .find(|(r, _, _)| *r == run)
                .map(|(_, rows, meta)| (rows.clone(), meta.clone()))
                .unwrap_or_default()
        }

        fn memory_hits(&self, _device: &str, run: RunId) -> Option<aemu_core::MemorySearch> {
            self.memory
                .lock()
                .unwrap()
                .iter()
                .find(|(r, _)| *r == run)
                .map(|(_, m)| m.clone())
        }
    }

    /// A call of `a.B.m` at `at_ms` with `args`, returning `ret`.
    pub fn call(at_ms: i64, args: &[&str], ret: Option<&str>) -> WatchCall {
        WatchCall {
            at_ms,
            method: "La/B;->m(Ljava/lang/String;)Ljava/lang/String;".into(),
            thread: "main".into(),
            args: args.iter().map(|a| WatchValue::for_tests(a)).collect(),
            ret: match ret {
                Some(r) => WatchOutcome::Returned(WatchValue::for_tests(r)),
                None => WatchOutcome::Void,
            },
            backtrace: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::testing as input;
    use super::testing::{FakeInspect, call};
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

    /// The galleys drawn, with their jobs.
    fn galleys(output: &egui::FullOutput) -> Vec<std::sync::Arc<egui::Galley>> {
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => Some(t.galley.clone()),
                _ => None,
            })
            .collect()
    }

    struct Bench {
        ctx: egui::Context,
        view: WatchView,
        hl: Highlighter,
    }

    impl Bench {
        fn new(view: WatchView) -> Bench {
            Bench {
                ctx: egui::Context::default(),
                view,
                hl: Highlighter::empty(),
            }
        }

        fn pass(&mut self, events: Vec<egui::Event>) -> egui::FullOutput {
            let (view, hl) = (&mut self.view, &self.hl);
            let mut output = self
                .ctx
                .run_ui(input::input((900.0, 1400.0), events), |ui| {
                    view.ui(ui, hl);
                });
            output.textures_delta.clear();
            output
        }

        fn drawn(&mut self) -> (Vec<String>, egui::FullOutput) {
            self.pass(vec![]);
            let out = self.pass(vec![]);
            (texts(&out).into_iter().map(|t| t.0).collect(), out)
        }

        /// Clicks the first `label` drawn; what was copied.
        fn click_copies(&mut self, label: &str) -> Vec<String> {
            self.pass(vec![]);
            let shown = texts(&self.pass(vec![]));
            let at = shown
                .iter()
                .find(|(t, _)| t == label)
                .unwrap_or_else(|| panic!("{label} in {shown:?}"))
                .1
                .center();
            let [down, up] = input::click_at(at);
            let mut outs = vec![self.pass(down), self.pass(up)];
            outs.push(self.pass(vec![]));
            outs.iter()
                .flat_map(|o| o.platform_output.commands.iter())
                .filter_map(|c| match c {
                    egui::OutputCommand::CopyText(t) => Some(t.clone()),
                    _ => None,
                })
                .collect()
        }
    }

    fn token() -> String {
        format!("ghp_{}", "Z9".repeat(18)) // secret-scan:allow
    }

    fn pulled(calls: Vec<aemu_core::WatchCall>) -> WatchView {
        let src = FakeInspect::default();
        src.add(RunId(7), calls);
        let mut v = WatchView::default();
        v.watched(RunId(7), "com.example.app");
        v.pull("d", &src);
        v
    }

    #[test]
    fn secret_values_marked_never_hidden() {
        let secret = token();
        let arg = format!("Authorization: token {secret}");
        let mut b = Bench::new(pulled(vec![call(1_000, &[&arg], Some("ok"))]));
        let (shown, out) = b.drawn();
        assert!(shown.contains(&arg), "in full: {shown:?}");
        assert!(
            !shown.iter().any(|t| t.contains("Show secret text")),
            "no gating: {shown:?}"
        );
        let warn = crate::theme::DARK.warn;
        let g = galleys(&out)
            .into_iter()
            .find(|g| g.text() == arg)
            .expect("the value's galley");
        let at = arg.find(&secret).unwrap();
        let marked: usize = g
            .job
            .sections
            .iter()
            .filter(|s| s.format.background == warn)
            .map(|s| s.byte_range.end.0 - s.byte_range.start.0)
            .sum();
        assert_eq!(marked, secret.len(), "the secret look on the token only");
        assert!(
            g.job
                .sections
                .iter()
                .filter(|s| s.byte_range.start.0 < at)
                .all(|s| s.format.background != warn)
        );
    }

    #[test]
    fn copy_call_copies_full_values() {
        let secret = token();
        let long = "x".repeat(4_000);
        let mut b = Bench::new(pulled(vec![call(
            1_000,
            &[&secret, &long],
            Some("returned value"),
        )]));
        let copied = b.click_copies(COPY_CALL_LABEL);
        assert_eq!(copied.len(), 1, "{copied:?}");
        let text = &copied[0];
        assert!(text.contains(&secret), "{text}");
        assert!(text.contains(&long), "not cut");
        assert!(text.contains("returned value"));
        assert!(text.contains("La/B;->m("));
        assert_eq!(
            *text,
            call_text(&call(1_000, &[&secret, &long], Some("returned value")))
        );
        // Nothing is copied without the click.
        let (_, out) = b.drawn();
        assert!(
            !out.platform_output
                .commands
                .iter()
                .any(|c| matches!(c, egui::OutputCommand::CopyText(_)))
        );
    }

    #[test]
    fn no_save_export_or_copy_all_actions() {
        let mut b = Bench::new(pulled(vec![
            call(1_000, &["a"], None),
            call(2_000, &["b"], None),
        ]));
        let (shown, _) = b.drawn();
        assert!(shown.iter().any(|t| t == COPY_CALL_LABEL), "{shown:?}");
        for t in &shown {
            let l = t.to_lowercase();
            assert!(!l.contains("save"), "{t}");
            assert!(!l.contains("export"), "{t}");
            assert!(!l.contains("copy all"), "{t}");
        }
    }

    #[test]
    fn times_are_24_hour() {
        // A call at 23:45:06.789 this computer's time.
        let day = 86_400_i64;
        let base = 20_000 * day;
        let offset = i64::from(aemu_platform::local_offset_secs(base));
        let at_ms = (base + 23 * 3600 + 45 * 60 + 6 - offset) * 1000 + 789;
        assert_eq!(call_time(at_ms), "23:45:06.789");
        let mut b = Bench::new(pulled(vec![call(at_ms, &["a"], None)]));
        let (shown, _) = b.drawn();
        assert!(shown.iter().any(|t| t == "23:45:06.789"), "{shown:?}");
        assert!(
            !shown.iter().any(|t| t.contains(" PM") || t.contains(" AM")),
            "{shown:?}"
        );
        assert!(call_text(&call(at_ms, &["a"], None)).starts_with("23:45:06.789 "));
    }

    #[test]
    fn rows_kept_after_the_run_ends_and_dropped_with_it() {
        let src = FakeInspect::default();
        src.add(RunId(7), vec![call(1, &["a"], None), call(2, &["b"], None)]);
        let mut v = WatchView::default();
        v.watched(RunId(7), "com.example.app");
        v.pull("d", &src);
        assert_eq!(v.calls(RunId(7)), 2);
        src.add(RunId(7), vec![call(3, &["c"], None)]);
        v.watched(RunId(7), "com.example.app");
        v.pull("d", &src);
        assert_eq!(v.calls(RunId(7)), 3, "only the new call is added");
        // The run left the core's list: the view keeps its own rows.
        src.forget(RunId(7));
        v.watched(RunId(7), "com.example.app");
        v.pull("d", &src);
        assert_eq!(v.calls(RunId(7)), 3);
        // The run no longer listed, or the device stopped: gone.
        v.retain(|_| false);
        assert_eq!(v.calls(RunId(7)), 0);
        let mut v = pulled(vec![call(1, &["a"], None)]);
        v.clear();
        assert_eq!(v.calls(RunId(7)), 0);
    }

    #[test]
    fn watch_view_caps_its_own_rows_and_says_older_removed() {
        let src = FakeInspect::default();
        let mut v = WatchView::default();
        let total = aemu_core::WATCH_CALLS_KEPT + 10;
        let calls: Vec<_> = (0..total).map(|i| call(i as i64, &["v"], None)).collect();
        src.add(RunId(7), calls);
        v.watched(RunId(7), "com.example.app");
        v.pull("d", &src);
        assert_eq!(v.calls(RunId(7)), aemu_core::WATCH_CALLS_KEPT);
        let mut b = Bench::new(v);
        let (shown, _) = b.drawn();
        assert!(
            shown.iter().any(|t| t == aemu_core::OLDER_CALLS_REMOVED),
            "{shown:?}"
        );
    }

    #[test]
    fn calls_of_a_run_without_rows_never_shows_another_run() {
        let mut v = pulled(vec![call(1, &["other run's value"], None)]);
        v.show(RunId(9));
        let mut b = Bench::new(v);
        let (shown, _) = b.drawn();
        assert!(
            shown.iter().any(|t| t == "No calls from run 9 yet."),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|t| t == "other run's value"), "{shown:?}");
    }

    #[test]
    fn watch_debug_shows_lengths_only() {
        let secret = token();
        let v = pulled(vec![call(1, &[&secret], Some(&secret))]);
        let d = format!("{v:?}");
        assert!(!d.contains(&secret), "{d}");
        assert!(!d.contains("com.example"), "{d}");
    }
}
