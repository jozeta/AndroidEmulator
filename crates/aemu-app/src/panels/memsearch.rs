//! "Search memory…" (M7 F9, D9.1–D9.5): one app process's memory searched
//! for a pattern, from the Processes tab's row menu (Research devices, app
//! processes only).
//!
//! The window takes the pattern (Text with "Also UTF-16LE", Hex with `??`,
//! or "Text, then regex": the prefix is scanned on the device, the regex
//! runs on this computer only), asks for consent naming the process and
//! its pid on every run, and shows the core's memory-only result: address,
//! module and offset or "anonymous", protection and the excerpt as hex and
//! printable text. A hit whose excerpt looks like a secret is hidden until
//! "Show secret text" (per window, never saved). Nothing here is logged,
//! saved or kept past the window.

use super::hexview::{NeedleMode, parse_needle};
use super::highlights::SHOW_SECRET;
use super::processes::app_package;
use super::scripts::CANCEL_LABEL;
use crate::model::Availability;
use crate::widgets::{self, muted, primary_button};
use aemu_core::{
    Command, ConsentFacts, DeviceKind, FRIDA_NEEDS_ROOT, FridaCommand, FridaRunState, Inspect,
    MemHit, MemPattern, MemorySearch, ProcessInfo, RunId, RunKind, RunView, consent_text,
    is_app_process,
};
use egui::{Id, Label, Modal, RichText, ScrollArea, TextEdit, Ui};

/// The row menu's item.
pub const MENU_LABEL: &str = "Search memory…";
/// Why the item is off for a process that isn't an app's.
pub const ONLY_APPS: &str = "Only app processes";
/// The consent's run button.
pub const CONSENT_RUN: &str = "Run as root";
/// The window's search button.
pub const SEARCH_LABEL: &str = "Search…";
/// Each hit's copy button.
pub const COPY_HIT: &str = "Copy hit";
/// What a hidden excerpt shows.
pub const HIDDEN: &str = "Hidden: looks like a secret";
/// How long a search may take to show up in the run list (seconds).
const START_WAIT: f64 = 15.0;
/// How long an ended run's result may take to arrive (seconds).
const RESULT_WAIT: f64 = 3.0;
/// Hits drawn per page.
const PAGE: usize = 200;
/// Longest typed field, in bytes.
const FIELD_BYTES: usize = 1024;

/// Whether "Search memory…" can be used on `p` now, or why not (D9.1):
/// Research devices only, app processes only, then Frida's own reason.
pub fn search_availability(kind: DeviceKind, p: &ProcessInfo, frida: Availability) -> Availability {
    if kind == DeviceKind::PlayStore {
        return Err(FRIDA_NEEDS_ROOT);
    }
    if !is_app_process(p) || app_package(&p.name).is_none() {
        return Err(ONLY_APPS);
    }
    frida
}

/// The pattern kinds the window offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PatternKind {
    #[default]
    Text,
    Hex,
    TextThenRegex,
}

impl PatternKind {
    const ALL: [PatternKind; 3] = [
        PatternKind::Text,
        PatternKind::Hex,
        PatternKind::TextThenRegex,
    ];

    fn label(self) -> &'static str {
        match self {
            PatternKind::Text => "Text",
            PatternKind::Hex => "Hex",
            PatternKind::TextThenRegex => "Text, then regex",
        }
    }
}

/// The typed pattern (never saved). `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct PatternForm {
    pub kind: PatternKind,
    pub text: String,
    /// "Also UTF-16LE", ticked by default.
    pub utf16le: bool,
    pub hex: String,
    pub prefix: String,
    pub regex: String,
}

impl Default for PatternForm {
    fn default() -> PatternForm {
        PatternForm {
            kind: PatternKind::Text,
            text: String::new(),
            utf16le: true,
            hex: String::new(),
            prefix: String::new(),
            regex: String::new(),
        }
    }
}

impl std::fmt::Debug for PatternForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PatternForm")
            .field("kind", &self.kind)
            .field("text_len", &self.text.len())
            .field("hex_len", &self.hex.len())
            .field("prefix_len", &self.prefix.len())
            .field("regex_len", &self.regex.len())
            .finish()
    }
}

impl PatternForm {
    /// The pattern, or why it can't be searched for.
    pub fn pattern(&self) -> Result<MemPattern, &'static str> {
        let p = match self.kind {
            PatternKind::Text => MemPattern::Text {
                text: self.text.clone(),
                utf16le: self.utf16le,
            },
            PatternKind::Hex => MemPattern::Hex(parse_needle(&self.hex, NeedleMode::Hex)?),
            PatternKind::TextThenRegex => {
                return MemPattern::text_then_regex(&self.prefix, &self.regex);
            }
        };
        match p.problem() {
            Some(why) => Err(why),
            None => Ok(p),
        }
    }
}

/// Where the window's search is.
#[derive(Debug, Default)]
enum Phase {
    /// Nothing sent yet.
    #[default]
    Idle,
    /// Sent at `since` (window time); `run` once it shows in the run list,
    /// `ended` when that run ended (window time).
    Waiting {
        since: f64,
        before: Vec<RunId>,
        run: Option<RunId>,
        ended: Option<(f64, String)>,
    },
    /// The search didn't start or ended without a result.
    Failed(String),
    /// The result (memory only), with each hit's secret look.
    Done(Box<Shown>),
}

/// A result as the window shows it.
struct Shown {
    result: MemorySearch,
    secret: Vec<bool>,
}

impl std::fmt::Debug for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shown")
            .field("result", &self.result)
            .finish()
    }
}

/// One process's search window.
#[derive(Debug)]
pub struct SearchWindow {
    pub pid: u32,
    /// The process's name as listed (plain).
    pub process: String,
    pub form: PatternForm,
    /// The form's pattern, checked once per change.
    checked: Option<(PatternForm, Result<MemPattern, &'static str>)>,
    /// The consent is open.
    consent: bool,
    phase: Phase,
    /// "Show secret text" (this window only, never saved).
    pub reveal: bool,
    page: usize,
}

/// The Search memory window of a device window (one at a time).
#[derive(Debug, Default)]
pub struct MemSearchView {
    pub window: Option<SearchWindow>,
}

/// Printable text of `bytes`: ASCII 0x20–0x7e as is, anything else `.`.
pub fn printable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                char::from(b)
            } else {
                '.'
            }
        })
        .collect()
}

/// `bytes` as lower-case hex pairs separated by spaces.
pub fn hex_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `hit`'s excerpt looks like a secret, read as UTF-8 or as
/// UTF-16LE (aligned on the hit).
pub fn hit_is_secret(hit: &MemHit) -> bool {
    let utf8 = String::from_utf8_lossy(&hit.excerpt);
    if !aemu_core::scan(&utf8).is_empty() {
        return true;
    }
    let skip = hit.at % 2;
    let units: Vec<u16> = hit
        .excerpt
        .get(skip..)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let utf16 = String::from_utf16_lossy(&units);
    !aemu_core::scan(&utf16).is_empty()
}

/// Where a hit is: `libc.so+0x1a2b`, or "anonymous".
pub fn hit_place(hit: &MemHit) -> String {
    match &hit.module {
        Some((name, offset)) => format!("{name}+0x{offset:x}"),
        None => "anonymous".to_owned(),
    }
}

/// One hit's row as the window shows it (what "Copy hit" copies): the
/// excerpt only when it isn't `secret` or `reveal` is on.
pub fn hit_text(hit: &MemHit, secret: bool, reveal: bool) -> String {
    let excerpt = if secret && !reveal {
        HIDDEN.to_owned()
    } else {
        format!("{}  |{}|", hex_text(&hit.excerpt), printable(&hit.excerpt))
    };
    format!(
        "0x{:x}  {}  {}  {excerpt}",
        hit.address,
        hit_place(hit),
        hit.protection
    )
}

impl MemSearchView {
    /// Opens the window for process `pid` named `process` (a window open
    /// for another process is replaced).
    pub fn open(&mut self, pid: u32, process: &str) {
        self.window = Some(SearchWindow {
            pid,
            process: aemu_core::sanitize_line(process, false),
            form: PatternForm::default(),
            checked: None,
            consent: false,
            phase: Phase::Idle,
            reveal: false,
            page: 0,
        });
    }

    /// The device stopped: the window and its hits go.
    pub fn device_stopped(&mut self) {
        self.window = None;
    }

    /// A memory search ended with `result` (pulled from the core): taken
    /// only by the window waiting for this process and pid.
    pub fn result_ready(&mut self, run: RunId, result: Option<MemorySearch>) {
        let Some(w) = self.window.as_mut() else {
            return;
        };
        let Phase::Waiting { run: claimed, .. } = &w.phase else {
            return;
        };
        let Some(result) = result else {
            return;
        };
        if claimed.is_some_and(|c| c != run) || result.pid != w.pid || result.process != w.process {
            return;
        }
        // A failed attach says why, never as an empty search.
        if let Some(why) = &result.not_started {
            w.phase = Phase::Failed(format!(
                "The search didn't start: {}",
                aemu_core::sanitize_line(why, false)
            ));
            return;
        }
        let secret = result.hits.iter().map(hit_is_secret).collect();
        w.phase = Phase::Done(Box::new(Shown { result, secret }));
        w.page = 0;
    }

    /// Follows the run list while a search is on its way: the run it
    /// started, and its end.
    fn follow(w: &mut SearchWindow, runs: &[RunView], now: f64) {
        let Phase::Waiting {
            since,
            before,
            run,
            ended,
        } = &mut w.phase
        else {
            return;
        };
        let package = app_package(&w.process).unwrap_or_default();
        if run.is_none() {
            *run = runs
                .iter()
                .find(|r| {
                    r.kind == RunKind::Inspect(Inspect::Memory)
                        && r.package == package
                        && !before.contains(&r.run)
                })
                .map(|r| r.run);
        }
        match run.and_then(|id| runs.iter().find(|r| r.run == id)) {
            Some(r) => {
                if let (FridaRunState::Ended(text), None) = (&r.state, &ended) {
                    *ended = Some((now, aemu_core::sanitize_line(text, false)));
                }
            }
            None if run.is_some() && ended.is_none() => {
                *ended = Some((now, "The run left the list".to_owned()));
            }
            None => {}
        }
        if let Some((at, text)) = ended
            && now - *at > RESULT_WAIT
        {
            w.phase = Phase::Failed(format!("The search ended without a result: {text}."));
        } else if run.is_none() && now - *since > START_WAIT {
            w.phase = Phase::Failed(
                "The search didn't start. The message in the panel says why.".to_owned(),
            );
        }
    }

    /// Draws the window and its consent; `frida` says whether a run can
    /// start now.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        device: &str,
        runs: &[RunView],
        frida: Availability,
        now: f64,
        out: &mut Vec<Command>,
    ) {
        let Some(w) = self.window.as_mut() else {
            return;
        };
        Self::follow(w, runs, now);
        if matches!(w.phase, Phase::Waiting { .. }) {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }
        let mut open = true;
        egui::Window::new(format!("Search memory of {} (pid {})", w.process, w.pid))
            .id(Id::unique(("memory-search", device)))
            .open(&mut open)
            .default_width(760.0)
            .default_height(520.0)
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| w.body(ui, frida, now));
        if w.consent {
            w.consent_ui(ctx, device, now, runs, out);
        }
        if !open {
            self.window = None;
        }
    }
}

impl SearchWindow {
    /// The form's pattern, checked again only when the form changed.
    fn pattern(&mut self) -> Result<MemPattern, &'static str> {
        if self.checked.as_ref().is_none_or(|(f, _)| *f != self.form) {
            self.checked = Some((self.form.clone(), self.form.pattern()));
        }
        self.checked
            .as_ref()
            .map_or(Err("Type something to search for"), |(_, p)| p.clone())
    }

    fn body(&mut self, ui: &mut Ui, frida: Availability, now: f64) {
        ui.horizontal(|ui| {
            for kind in PatternKind::ALL {
                ui.radio_value(&mut self.form.kind, kind, kind.label());
            }
        });
        let field = |ui: &mut Ui, text: &mut String, hint: &str| {
            ui.add(
                TextEdit::singleline(text)
                    .hint_text(hint)
                    .char_limit(FIELD_BYTES)
                    .desired_width(f32::INFINITY),
            );
        };
        match self.form.kind {
            PatternKind::Text => {
                field(ui, &mut self.form.text, "Text to find");
                ui.checkbox(&mut self.form.utf16le, "Also UTF-16LE");
            }
            PatternKind::Hex => {
                field(ui, &mut self.form.hex, "Hex bytes, ?? for any byte");
            }
            PatternKind::TextThenRegex => {
                field(ui, &mut self.form.prefix, "Prefix (at least 3 bytes)");
                field(ui, &mut self.form.regex, "Regex, from the prefix on");
                muted(
                    ui,
                    "The prefix is searched on the device; the regex runs on this computer only.",
                );
            }
        }
        let pattern = self.pattern();
        let waiting = matches!(self.phase, Phase::Waiting { .. });
        let why = pattern
            .as_ref()
            .err()
            .copied()
            .or(frida.err())
            .or(waiting.then_some("A search is running"));
        ui.horizontal(|ui| {
            if primary_button(ui, why.is_none(), SEARCH_LABEL).clicked() && why.is_none() {
                self.consent = true;
            }
            if let Some(why) = why {
                muted(ui, why);
            }
        });
        ui.separator();
        match &self.phase {
            Phase::Idle => muted(ui, "Hits are shown here and kept in memory only."),
            Phase::Waiting { since, .. } => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(
                        ui,
                        format!(
                            "Searching… {} s (at most {} s)",
                            (now - since).max(0.0) as u64,
                            aemu_core::MEM_LIMIT.as_secs()
                        ),
                    );
                });
            }
            Phase::Failed(text) => {
                ui.label(RichText::new(text.as_str()).strong());
            }
            Phase::Done(_) => self.results(ui),
        }
    }

    fn results(&mut self, ui: &mut Ui) {
        let Phase::Done(shown) = &self.phase else {
            return;
        };
        let r = &shown.result;
        let n = r.hits.len();
        let mib = r.scanned >> 20;
        ui.label(
            RichText::new(format!(
                "{n} {} · {mib} MiB scanned",
                if n == 1 { "hit" } else { "hits" }
            ))
            .strong(),
        );
        for line in r.partial.iter().chain(&r.notes) {
            ui.add(Label::new(RichText::new(line.as_str()).small()).wrap());
        }
        let hidden = shown.secret.iter().filter(|s| **s).count();
        let mut reveal = self.reveal;
        ui.horizontal(|ui| {
            if widgets::switch(ui, reveal, SHOW_SECRET, true).clicked() {
                reveal = !reveal;
            }
            if hidden > 0 && !reveal {
                muted(
                    ui,
                    format!(
                        "{hidden} {} hidden: {}",
                        if hidden == 1 { "hit" } else { "hits" },
                        "they look like secrets"
                    ),
                );
            }
        });
        let pages = n.div_ceil(PAGE).max(1);
        let mut page = self.page.min(pages - 1);
        if pages > 1 {
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(page > 0, egui::Button::new("Previous"))
                    .clicked()
                {
                    page -= 1;
                }
                muted(ui, format!("Page {} of {pages}", page + 1));
                if ui
                    .add_enabled(page + 1 < pages, egui::Button::new("Next"))
                    .clicked()
                {
                    page += 1;
                }
            });
        }
        let mut copy = None;
        ScrollArea::vertical()
            .id_salt("memory-hits")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (i, hit) in r.hits.iter().enumerate().skip(page * PAGE).take(PAGE) {
                    let secret = shown.secret.get(i).copied().unwrap_or(true);
                    let row = hit_text(hit, secret, reveal);
                    ui.horizontal(|ui| {
                        if ui.small_button(COPY_HIT).clicked() {
                            copy = Some(row.clone());
                        }
                        ui.add(Label::new(RichText::new(row.as_str()).monospace().small()).wrap());
                    });
                }
            });
        if let Some(text) = copy {
            ui.ctx().copy_text(text);
        }
        self.reveal = reveal;
        self.page = page;
    }

    /// The consent (every run; no "don't ask again"): the search goes only
    /// from "Run as root", and the consent is used once.
    fn consent_ui(
        &mut self,
        ctx: &egui::Context,
        device: &str,
        now: f64,
        runs: &[RunView],
        out: &mut Vec<Command>,
    ) {
        let package = app_package(&self.process).unwrap_or_default().to_owned();
        let question = consent_text(
            &RunKind::Inspect(Inspect::Memory),
            &package,
            &ConsentFacts {
                process: Some(self.process.clone()),
                pid: Some(self.pid),
                watch_use: false,
            },
        );
        let mut close = false;
        let mut run = false;
        let response = Modal::new(Id::unique(("memory-search-consent", device))).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.heading("Search the memory as root?");
            ui.add_space(4.0);
            ui.add(Label::new(question.as_str()).wrap());
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button(CONSENT_RUN).clicked() {
                    run = true;
                    close = true;
                }
                if primary_button(ui, true, CANCEL_LABEL).clicked() {
                    close = true;
                }
            });
        });
        if run && let Ok(pattern) = self.pattern() {
            out.push(Command::Frida(FridaCommand::SearchMemory {
                device: device.to_owned(),
                pid: self.pid,
                process: self.process.clone(),
                pattern,
            }));
            self.phase = Phase::Waiting {
                since: now,
                before: runs
                    .iter()
                    .filter(|r| r.kind == RunKind::Inspect(Inspect::Memory))
                    .map(|r| r.run)
                    .collect(),
                run: None,
                ended: None,
            };
            self.reveal = false;
        }
        if close || response.should_close() {
            self.consent = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::testing as input;
    use super::*;

    fn ps(user: &str, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 4242,
            ppid: 1,
            user: user.into(),
            state: "S".into(),
            name: name.into(),
            rss_kb: None,
            cpu_tenths: None,
        }
    }

    #[test]
    fn menu_reason_only_app_processes() {
        let research = DeviceKind::Research;
        assert_eq!(
            search_availability(research, &ps("system", "system_server"), Ok(())),
            Err(ONLY_APPS)
        );
        assert_eq!(ONLY_APPS, "Only app processes");
        assert_eq!(
            search_availability(research, &ps("root", "init"), Ok(())),
            Err(ONLY_APPS)
        );
        assert_eq!(
            search_availability(research, &ps("u0_a123", "com.example.app"), Ok(())),
            Ok(())
        );
        assert_eq!(
            search_availability(research, &ps("u0_a123", "com.example.app:remote"), Ok(())),
            Ok(())
        );
        // Frida's own reason comes after the app check.
        assert_eq!(
            search_availability(research, &ps("u0_a123", "com.example.app"), Err("Frida")),
            Err("Frida")
        );
    }

    #[test]
    fn play_store_reason() {
        assert_eq!(
            search_availability(
                DeviceKind::PlayStore,
                &ps("u0_a123", "com.example.app"),
                Ok(())
            ),
            Err(FRIDA_NEEDS_ROOT)
        );
    }

    fn hit(excerpt: &[u8], at: usize) -> MemHit {
        MemHit {
            address: 0x7f00_1000,
            module: Some(("libapp.so".into(), 0x1a2b)),
            protection: "rw-p".into(),
            excerpt: excerpt.to_vec(),
            at,
        }
    }

    // A deliberate fake token for the hiding tests.
    const SECRET: &str = "token ghp_abcdefghijklmnopqrstuvwxyz0123456789 end"; // secret-scan:allow

    fn result(hits: Vec<MemHit>) -> MemorySearch {
        MemorySearch {
            process: "com.example.app".into(),
            pid: 4242,
            hits,
            scanned: 3 << 20,
            partial: vec!["Partial: 2 ranges over 512 MiB weren't searched.".into()],
            notes: vec![],
            not_started: None,
        }
    }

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

    /// The view in a window.
    struct Bench {
        ctx: egui::Context,
        view: MemSearchView,
        runs: Vec<RunView>,
    }

    impl Bench {
        fn new() -> Bench {
            let mut view = MemSearchView::default();
            view.open(4242, "com.example.app");
            Bench {
                ctx: egui::Context::default(),
                view,
                runs: vec![],
            }
        }

        fn pass(&mut self, events: Vec<egui::Event>) -> (Vec<Command>, egui::FullOutput) {
            let mut out = vec![];
            let view = &mut self.view;
            let runs = &self.runs;
            let mut output = self
                .ctx
                .run_ui(input::input((1200.0, 1400.0), events), |ui| {
                    view.ui(ui.ctx(), "d", runs, Ok(()), 1.0, &mut out);
                });
            output.textures_delta.clear();
            (out, output)
        }

        fn drawn(&mut self) -> Vec<String> {
            self.pass(vec![]);
            texts(&self.pass(vec![]).1)
                .into_iter()
                .map(|t| t.0)
                .collect()
        }

        fn click(&mut self, label: &str) -> (Vec<Command>, egui::FullOutput) {
            self.pass(vec![]);
            let shown = texts(&self.pass(vec![]).1);
            let at = shown
                .iter()
                .rev()
                .find(|(t, _)| t == label)
                .unwrap_or_else(|| panic!("{label} in {shown:?}"))
                .1
                .center();
            let [down, up] = input::click_at(at);
            let (mut out, _) = self.pass(down);
            let (more, output) = self.pass(up);
            out.extend(more);
            (out, output)
        }

        /// The search is sent and its result arrived.
        fn with_result(&mut self, r: MemorySearch) {
            self.view.window.as_mut().unwrap().form.text = "token".into();
            self.click(SEARCH_LABEL);
            let (out, _) = self.click(CONSENT_RUN);
            assert_eq!(out.len(), 1, "{out:?}");
            self.view.result_ready(RunId(7), Some(r));
        }
    }

    fn copied(output: &egui::FullOutput) -> Option<String> {
        output
            .platform_output
            .commands
            .iter()
            .find_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
    }

    #[test]
    fn secret_hits_hidden_until_show_secret_text() {
        let mut b = Bench::new();
        b.with_result(result(vec![
            hit(SECRET.as_bytes(), 6),
            hit(b"plain words here", 0),
        ]));
        let shown = b.drawn().join("\n");
        assert!(!shown.contains("ghp_"), "{shown}");
        assert!(shown.contains(HIDDEN), "{shown}");
        assert!(shown.contains("|plain words here|"), "{shown}");
        assert!(shown.contains("Partial: 2 ranges over 512 MiB"), "{shown}");
        // UTF-16LE text is found too.
        let wide: Vec<u8> = SECRET.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(hit_is_secret(&hit(&wide, 0)));
        b.click(SHOW_SECRET);
        let shown = b.drawn().join("\n");
        assert!(shown.contains("ghp_"), "{shown}");
        // Per window: a new window starts hidden.
        b.view.open(4242, "com.example.app");
        assert!(!b.view.window.as_ref().unwrap().reveal);
    }

    #[test]
    fn copy_hit_copies_row_as_shown() {
        let mut b = Bench::new();
        b.with_result(result(vec![hit(SECRET.as_bytes(), 6)]));
        b.drawn();
        let (_, output) = b.click(COPY_HIT);
        let text = copied(&output).expect("copied");
        let h = hit(SECRET.as_bytes(), 6);
        assert_eq!(text, hit_text(&h, true, false));
        assert!(text.contains("libapp.so+0x1a2b") && text.contains("rw-p"));
        assert!(text.contains(HIDDEN) && !text.contains("ghp_"), "{text}");
        b.click(SHOW_SECRET);
        let (_, output) = b.click(COPY_HIT);
        let text = copied(&output).expect("copied");
        assert_eq!(text, hit_text(&h, true, true));
        assert!(text.contains("ghp_"));
        // Anonymous memory says so.
        let anon = MemHit { module: None, ..h };
        assert!(hit_text(&anon, false, false).contains("  anonymous  "));
    }

    #[test]
    fn consent_text_exact() {
        let mut b = Bench::new();
        b.view.window.as_mut().unwrap().form.text = "abc".into();
        let (out, _) = b.click(SEARCH_LABEL);
        assert!(out.is_empty(), "nothing before consent");
        let shown = b.drawn();
        let want = "Search the memory of `com.example.app` (pid 4242) as root? Hits are shown \
                    on screen and kept in memory only.";
        assert!(shown.iter().any(|t| t == want), "{shown:?}");
        assert!(
            !shown.iter().any(|t| t.to_lowercase().contains("ask again")),
            "{shown:?}"
        );
        let (out, _) = b.click(CONSENT_RUN);
        match out.as_slice() {
            [
                Command::Frida(FridaCommand::SearchMemory {
                    device,
                    pid,
                    process,
                    pattern,
                }),
            ] => {
                assert_eq!((device.as_str(), *pid), ("d", 4242));
                assert_eq!(process, "com.example.app");
                assert_eq!(
                    *pattern,
                    MemPattern::Text {
                        text: "abc".into(),
                        utf16le: true
                    }
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(!b.view.window.as_ref().unwrap().consent, "used once");
    }

    #[test]
    fn result_only_for_its_process() {
        let mut b = Bench::new();
        b.with_result(MemorySearch {
            pid: 1,
            ..result(vec![])
        });
        assert!(matches!(
            b.view.window.as_ref().unwrap().phase,
            Phase::Waiting { .. }
        ));
        // Pulled from the core's store, as the device window does.
        use super::super::watch::{InspectSource, testing::FakeInspect};
        let src = FakeInspect::default();
        src.set_memory(RunId(7), result(vec![]));
        b.view
            .result_ready(RunId(7), src.memory_hits("d", RunId(7)));
        assert!(matches!(
            b.view.window.as_ref().unwrap().phase,
            Phase::Done(_)
        ));
        src.forget(RunId(7));
        assert!(src.memory_hits("d", RunId(7)).is_none());
    }

    #[test]
    fn attach_failure_shows_its_reason() {
        // Review of T18 (M2): a failed attach says why, never an empty
        // Partial result.
        let mut b = Bench::new();
        b.with_result(MemorySearch {
            not_started: Some("Frida couldn't start: unable to access process".into()),
            ..result(vec![])
        });
        let shown = b.drawn().join("\n");
        assert!(
            shown.contains(
                "The search didn't start: Frida couldn't start: unable to access process"
            ),
            "{shown}"
        );
        assert!(!shown.contains("0 hits"), "{shown}");
        assert!(!shown.contains("Partial: 2 ranges"), "{shown}");
    }

    #[test]
    fn skipped_ranges_are_shown() {
        let mut b = Bench::new();
        b.with_result(MemorySearch {
            partial: vec![
                "Partial: 2 ranges of our Frida agent weren't searched (its own memory).".into(),
            ],
            ..result(vec![])
        });
        let shown = b.drawn().join("\n");
        assert!(shown.contains("2 ranges of our Frida agent"), "{shown}");
    }

    #[test]
    fn search_that_never_starts_says_so() {
        let mut b = Bench::new();
        b.view.window.as_mut().unwrap().form.text = "abc".into();
        b.click(SEARCH_LABEL);
        b.click(CONSENT_RUN);
        let w = b.view.window.as_mut().unwrap();
        MemSearchView::follow(w, &[], 1.0 + START_WAIT + 1.0);
        assert!(matches!(&w.phase, Phase::Failed(t) if t.contains("didn't start")));
    }

    #[test]
    fn pattern_form_rules() {
        let mut f = PatternForm::default();
        assert!(f.utf16le, "Also UTF-16LE is ticked by default");
        assert!(f.pattern().is_err());
        f.kind = PatternKind::Hex;
        f.hex = "de ?? ef".into();
        assert!(f.pattern().is_ok());
        f.hex = "?? de".into();
        assert!(f.pattern().is_err());
        f.kind = PatternKind::TextThenRegex;
        f.prefix = "FL".into();
        f.regex = "FLAG\\{.*\\}".into();
        assert!(f.pattern().is_err());
        f.prefix = "FLA".into();
        assert!(f.pattern().is_ok());
        assert!(!format!("{f:?}").contains("FLA"));
    }
}
