//! Intruder-lite: a Repeater tab's attack mode. The user marks positions
//! (`§…§`) in the head or the body, picks Sniper or Battering ram, the
//! payloads (a list, numbers, or a text file the core reads and checks)
//! and the rate, and confirms every run in a dialog that names the
//! target's `host:port`, the request count and the rate, with the box "I
//! own this system or have permission to test it" (decision 14; Start stays
//! off until it is ticked). The dialog is made fresh for each run and
//! forgotten after it; the host it names is the Target field's, never the
//! head's. The core checks the consent again.
//!
//! Results came from the network and are untrusted: payloads, errors and
//! previews are cut and made plain (`sanitize_line`, `plain_body`), drawn
//! as labels only, the preview at most [`PREVIEW_BYTES`]. A tab keeps at
//! most [`KEPT_PREVIEWS`] bytes of previews; later rows keep none. Rows are
//! sorted when they arrive or the sort changes, never per frame.

use super::inspector::{is_text, plain_body};
use super::listnav::ListNav;
use super::rawedit::RawEditor;
use super::table::{self, Col, Spec, mono};
use crate::theme;
use crate::widgets::{muted, primary_button, truncate};
use aemu_core::{
    Attack, Command, DEFAULT_CONCURRENCY, DEFAULT_RATE, Event, IntruderCommand, IntruderConsent,
    IntruderPlan, MARK, MAX_CONCURRENCY, MAX_RATE, MAX_REQUESTS, PREVIEW_BYTES, PayloadFile,
    Payloads, RUN_STOPPED, ResultRow, anomaly_scores, check_plan, clamp_concurrency, clamp_rate,
    expand, host_port, load_payloads, parse_target, positions, request_count, sanitize_line,
};
use egui::{Button, Id, Label, RichText, ScrollArea, TextEdit, Ui, vec2};
use std::fmt;
use std::ops::Range;
use std::path::PathBuf;

/// The button that switches a Repeater tab to Intruder mode.
pub const ATTACK: &str = "Attack…";
/// The button back to the Repeater.
pub const BACK: &str = "Back to Repeater";
/// Wraps the selection in markers.
pub const ADD_MARK: &str = "Add §";
/// Takes every marker out.
pub const CLEAR_MARKS: &str = "Clear §";
/// Opens the consent dialog.
pub const START_ASK: &str = "Start…";
/// The dialog's Start.
pub const START: &str = "Start";
/// The consent box.
pub const CONSENT_BOX: &str = "I own this system or have permission to test it";
/// The dialog's reminder.
pub const CONSENT_NOTE: &str = "Only test systems you own or have permission to test.";
/// Sends the picked result's request to a new Repeater tab.
pub const SEND_ROW: &str = "Send to Repeater";
/// Why Add § did nothing.
pub const SELECT_FIRST: &str = "Click into the head or the body first, then select the value";
/// Why Attack… is off for a stored binary body.
pub const NEEDS_TEXT_BODY: &str = "An attack needs a text body";
/// Why Start… and Start are off while another tab of the window runs one.
pub const OTHER_TAB_RUNS: &str = "Another tab in this window is running Intruder.";
/// While the core counts a payload file.
pub const COUNTING: &str = "Counting…";
/// Preview bytes a tab keeps in all (later rows keep none).
pub const KEPT_PREVIEWS: usize = 16 * 1024 * 1024;
/// Characters of a payload drawn in the table.
const PAYLOAD_CHARS: usize = 200;
/// Characters of a reason or error drawn.
const LINE_CHARS: usize = 300;
/// Characters of a file name drawn.
const NAME_CHARS: usize = 80;

/// The results table's columns.
pub const RESULT_COLUMNS: [Col<'static>; 6] = [
    Col::new("#", 56.0).numeric().priority(3),
    Col::fill("Payload"),
    Col::new("Status", 90.0).priority(1),
    Col::new("Length", 80.0).numeric().priority(2),
    Col::new("ms", 64.0).numeric().priority(4),
    Col::new("Anomaly", 90.0).priority(1),
];
/// What the anomaly score counts (shown under the table).
pub const ANOMALY_NOTE: &str = "Anomaly: +2 a status unlike most, +1 a length off the median, +1 over 3× the median time, +1 an error.";

/// Wraps characters `chars` of `text` (either order, clamped to the text)
/// in markers; the selection inside them.
pub fn add_marker(text: &mut String, chars: Range<usize>) -> Range<usize> {
    let count = text.chars().count();
    let (a, b) = (
        chars.start.min(chars.end).min(count),
        chars.start.max(chars.end).min(count),
    );
    let byte = |text: &str, c: usize| text.char_indices().nth(c).map_or(text.len(), |(i, _)| i);
    let end = byte(text, b);
    text.insert(end, MARK);
    let start = byte(text, a);
    text.insert(start, MARK);
    a + 1..b + 1
}

/// `text` without markers.
fn without_marks(text: &str) -> String {
    text.chars().filter(|c| *c != MARK).collect()
}

/// Where the payloads come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Source {
    #[default]
    List,
    Numbers,
    File,
}

/// The field Add § works on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Head,
    Body,
}

/// The consent dialog of one run (made fresh each time).
struct Consent {
    host: String,
    line: String,
    ticked: bool,
    plan: IntruderPlan,
    /// The request count the dialog names.
    requests: usize,
}

/// A payload file's count, as the core gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Count {
    /// To be asked for (the next pass sends the command).
    Wanted(PathBuf),
    Counting(PathBuf),
    Counted(PathBuf, Result<usize, String>),
}

/// The column the results are sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortCol {
    N,
    Payload,
    Status,
    Length,
    Ms,
    Anomaly,
}

impl SortCol {
    fn of(col: usize) -> SortCol {
        match col {
            1 => SortCol::Payload,
            2 => SortCol::Status,
            3 => SortCol::Length,
            4 => SortCol::Ms,
            5 => SortCol::Anomaly,
            _ => SortCol::N,
        }
    }

    fn index(self) -> usize {
        match self {
            SortCol::N => 0,
            SortCol::Payload => 1,
            SortCol::Status => 2,
            SortCol::Length => 3,
            SortCol::Ms => 4,
            SortCol::Anomaly => 5,
        }
    }
}

/// A run's request as the plan had it, for "Send to Repeater".
struct Snapshot {
    target: String,
    head: String,
    body: String,
    attack: Attack,
    positions: usize,
}

/// One run: started (awaiting its first event), running, or ended.
struct Run {
    /// The core's run number (`None` until its first event).
    id: Option<u64>,
    host: String,
    snapshot: Snapshot,
    sent: usize,
    total: usize,
    done: bool,
    stopping: bool,
    /// Why it ended early (plain), if it did.
    stopped: Option<String>,
    rows: Vec<ResultRow>,
    scores: Vec<u8>,
    /// Indices into `rows`, in the order shown.
    order: Vec<usize>,
    /// The sort column and whether from the biggest.
    sort: (SortCol, bool),
    /// The row picked (an index into `rows`).
    picked: Option<usize>,
    nav: ListNav,
    /// The picked row's preview lines, made once.
    preview: Option<(usize, Vec<String>)>,
    /// Preview bytes kept.
    kept: usize,
    sorts: u64,
}

impl Run {
    fn new(host: String, snapshot: Snapshot) -> Run {
        Run {
            id: None,
            host,
            snapshot,
            sent: 0,
            total: 0,
            done: false,
            stopping: false,
            stopped: None,
            rows: Vec::new(),
            scores: Vec::new(),
            order: Vec::new(),
            sort: (SortCol::N, false),
            picked: None,
            nav: ListNav::default(),
            preview: None,
            kept: 0,
            sorts: 0,
        }
    }

    fn running(&self) -> bool {
        !self.done
    }

    /// Sorts the rows (on new rows or a new sort only); the picked row
    /// stays picked.
    fn resort(&mut self) {
        let (col, desc) = self.sort;
        let rows = &self.rows;
        let scores = &self.scores;
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|&a, &b| {
            let (Some(ra), Some(rb)) = (rows.get(a), rows.get(b)) else {
                return std::cmp::Ordering::Equal;
            };
            let by = match col {
                SortCol::N => ra.n.cmp(&rb.n),
                SortCol::Payload => ra.payload.cmp(&rb.payload),
                SortCol::Status => ra.status.cmp(&rb.status),
                SortCol::Length => ra.len.cmp(&rb.len),
                SortCol::Ms => ra.ms.cmp(&rb.ms),
                SortCol::Anomaly => scores.get(a).cmp(&scores.get(b)),
            };
            let by = if desc { by.reverse() } else { by };
            by.then(ra.n.cmp(&rb.n))
        });
        self.order = order;
        self.sorts += 1;
        let at = self
            .picked
            .and_then(|p| self.order.iter().position(|&i| i == p));
        self.nav.restore(at.into_iter().collect(), at, at);
    }

    /// The rows of one event (each preview cut; past the tab's cap, none).
    fn add_rows(&mut self, rows: &[ResultRow]) {
        for r in rows {
            let mut r = r.clone();
            r.preview.truncate(PREVIEW_BYTES);
            if self.kept + r.preview.len() > KEPT_PREVIEWS {
                r.preview = Vec::new();
            } else {
                self.kept += r.preview.len();
            }
            self.rows.push(r);
        }
        if !rows.is_empty() {
            self.scores = anomaly_scores(&self.rows);
            self.resort();
        }
    }

    /// Row `i`'s request with its payload: target, head and body.
    fn expanded(&self, i: usize) -> Option<(String, String, String)> {
        let r = self.rows.get(i)?;
        let s = &self.snapshot;
        // Sniper sends every payload at position 0, then at 1, …
        let position = match s.attack {
            Attack::Sniper if s.positions > 0 && self.total > 0 => {
                r.n / (self.total / s.positions).max(1)
            }
            _ => 0,
        };
        let (head, body) = expand(&s.head, &s.body, s.attack, &r.payload, position);
        Some((s.target.clone(), head, body))
    }
}

/// A tab's Intruder: its settings, the dialog while it asks, and the
/// last run.
pub struct Intruder {
    pub attack: Attack,
    pub source: Source,
    /// The list, one payload per line (blank lines skipped).
    pub list: String,
    pub from: i64,
    pub to: i64,
    pub step: i64,
    pub file: Option<PathBuf>,
    pub rate: u32,
    pub concurrency: u32,
    consent: Option<Consent>,
    run: Option<Run>,
    /// Why the last Start… or Add § did nothing, plain.
    problem: Option<String>,
    /// "Load file…" was clicked (the view hands the picker on).
    want_file: bool,
    /// "Send to Repeater" was clicked: the row's target, head and body.
    to_repeater: Option<(String, String, String)>,
    last_field: Option<Field>,
    /// The payload file's count.
    count: Option<Count>,
    /// Start… with a payload file: the plan and host whose dialog opens
    /// once the file is counted.
    after_count: Option<(IntruderPlan, String)>,
}

impl Default for Intruder {
    fn default() -> Self {
        Intruder {
            attack: Attack::Sniper,
            source: Source::List,
            list: String::new(),
            from: 1,
            to: 10,
            step: 1,
            file: None,
            rate: DEFAULT_RATE,
            concurrency: DEFAULT_CONCURRENCY,
            consent: None,
            run: None,
            problem: None,
            want_file: false,
            to_repeater: None,
            last_field: None,
            count: None,
            after_count: None,
        }
    }
}

/// Counts and flags only: payloads and results may hold secrets.
impl fmt::Debug for Intruder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Intruder")
            .field("attack", &self.attack)
            .field("source", &self.source)
            .field("rate", &self.rate)
            .field("concurrency", &self.concurrency)
            .field("asking", &self.consent.is_some())
            .field("rows", &self.run.as_ref().map(|r| r.rows.len()))
            .finish_non_exhaustive()
    }
}

/// "Send 6 requests to host:port at 2 per second."
fn consent_line(requests: usize, host: &str, rate: u32) -> String {
    match requests {
        1 => format!("Send 1 request to {host} at {rate} per second."),
        n => format!("Send {n} requests to {host} at {rate} per second."),
    }
}

/// The dots and the number of an anomaly score: "●●○ 2".
pub fn anomaly_text(score: u8) -> String {
    let filled = usize::from(score.min(3));
    format!("{}{} {score}", "●".repeat(filled), "○".repeat(3 - filled))
}

impl Intruder {
    /// A run is under way (or awaits its first event).
    pub fn running(&self) -> bool {
        self.run.as_ref().is_some_and(Run::running)
    }

    /// Has results (closing the tab asks first).
    pub fn has_results(&self) -> bool {
        self.run.as_ref().is_some_and(|r| !r.rows.is_empty())
    }

    /// The run waits for its first event.
    pub fn awaiting(&self) -> bool {
        self.run.as_ref().is_some_and(|r| r.id.is_none() && !r.done)
    }

    /// The core's number of this tab's run, once known.
    pub fn run_id(&self) -> Option<u64> {
        self.run.as_ref().and_then(|r| r.id)
    }

    /// The consent dialog is open, or waits for the file's count.
    pub fn asking(&self) -> bool {
        self.consent.is_some() || self.after_count.is_some()
    }

    /// The core counts the payload file now.
    fn counting(&self) -> bool {
        matches!(self.count, Some(Count::Wanted(_) | Count::Counting(_)))
    }

    /// The last run's progress: sent and total (tests).
    #[cfg(test)]
    pub fn progress(&self) -> Option<(usize, usize)> {
        self.run.as_ref().map(|r| (r.sent, r.total))
    }

    /// The order the rows are shown in, as their numbers (tests).
    #[cfg(test)]
    pub fn shown_order(&self) -> Vec<usize> {
        self.run.as_ref().map_or_else(Vec::new, |r| {
            r.order
                .iter()
                .filter_map(|&i| r.rows.get(i).map(|row| row.n))
                .collect()
        })
    }

    /// How often the rows were sorted (tests).
    #[cfg(test)]
    pub fn sorts(&self) -> u64 {
        self.run.as_ref().map_or(0, |r| r.sorts)
    }

    /// "Load file…" was clicked (once).
    pub fn take_want_file(&mut self) -> bool {
        std::mem::take(&mut self.want_file)
    }

    /// The request of the row whose "Send to Repeater" was clicked (once).
    pub fn take_to_repeater(&mut self) -> Option<(String, String, String)> {
        self.to_repeater.take()
    }

    /// The payload file chosen (none: cancelled). Only the path is kept;
    /// the core reads and checks the file when the run starts.
    pub fn file_chosen(&mut self, path: Option<PathBuf>) {
        if let Some(p) = path {
            self.count = Some(Count::Wanted(p.clone()));
            self.file = Some(p);
            self.source = Source::File;
        }
    }

    /// Asks the core to count the file wanted, once.
    fn send_count(&mut self, window: &str, out: &mut Vec<Command>) {
        if let Some(Count::Wanted(path)) = &self.count {
            let path = path.clone();
            out.push(Command::Intruder(IntruderCommand::CountFile {
                window: window.to_string(),
                path: PayloadFile(path.clone()),
            }));
            self.count = Some(Count::Counting(path));
        }
    }

    /// The core's count of payload file `path` (another file's is
    /// ignored); a Start… that waits for it opens its dialog, or says why
    /// it can't.
    pub fn on_file_counted(&mut self, path: &PayloadFile, result: &Result<usize, String>) {
        if !matches!(&self.count, Some(Count::Counting(p)) if *p == path.0) {
            return;
        }
        self.count = Some(Count::Counted(path.0.clone(), result.clone()));
        let Some((plan, host)) = self.after_count.take() else {
            return;
        };
        if plan.payloads != Payloads::File(path.0.clone()) {
            return;
        }
        let requests = match result {
            Ok(n) => request_count(&plan, *n),
            Err(why) => {
                self.problem = Some(plain(why));
                return;
            }
        };
        if requests > MAX_REQUESTS {
            self.problem = Some(format!(
                "The run would send {requests} requests; at most 10 000 are allowed"
            ));
            return;
        }
        if requests == 0 {
            self.problem = Some("The run would send no request".into());
            return;
        }
        self.open_dialog(plan, host, requests);
    }

    fn open_dialog(&mut self, plan: IntruderPlan, host: String, requests: usize) {
        self.consent = Some(Consent {
            line: consent_line(requests, &host, plan.rate),
            host,
            ticked: false,
            plan,
            requests,
        });
    }

    /// The payloads as set.
    fn payloads(&self) -> Payloads {
        match self.source {
            Source::List => Payloads::List(
                self.list
                    .split('\n')
                    .map(|l| l.strip_suffix('\r').unwrap_or(l))
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned)
                    .collect(),
            ),
            Source::Numbers => Payloads::Numbers {
                from: self.from,
                to: self.to,
                step: self.step,
            },
            Source::File => Payloads::File(self.file.clone().unwrap_or_default()),
        }
    }

    /// Start…: checks the plan and opens a fresh dialog (box clear), or
    /// says why it can't run. A payload file is counted first (again), so
    /// the dialog names the exact count.
    fn ask(&mut self, target: &str, head: &str, body: &str) {
        self.consent = None;
        self.after_count = None;
        self.problem = None;
        if self.source == Source::File && self.file.is_none() {
            self.problem = Some("Choose a payload file first".into());
            return;
        }
        let plan = IntruderPlan {
            target: target.trim().to_string(),
            head: head.to_string(),
            body: body.to_string(),
            attack: self.attack,
            payloads: self.payloads(),
            rate: clamp_rate(self.rate),
            concurrency: clamp_concurrency(self.concurrency),
        };
        // The host named is the Target field's, never the head's.
        let host = match parse_target(&plan.target) {
            Ok(t) => host_port(&t),
            Err(why) => {
                self.problem = Some(plain(&why));
                return;
            }
        };
        let requests = match &plan.payloads {
            Payloads::File(path) => {
                // Checked by the core when counted and again at Start.
                self.count = Some(Count::Wanted(path.clone()));
                None
            }
            p => match load_payloads(p) {
                Ok(list) => Some(request_count(&plan, list.len())),
                Err(why) => {
                    self.problem = Some(plain(&why));
                    return;
                }
            },
        };
        // A check before asking; the core checks again with the answer.
        let assumed = IntruderConsent {
            hosts: vec![host.clone()],
            owner_confirmed: true,
            expected_requests: requests.unwrap_or_default(),
        };
        if let Err(why) = check_plan(&plan, &assumed) {
            self.problem = Some(plain(&why));
            self.count = None;
            return;
        }
        match requests {
            Some(n) => self.open_dialog(plan, host, n),
            None => self.after_count = Some((plan, host)),
        }
    }

    /// The dialog's Start: the run starts with what the dialog named, and
    /// the dialog is forgotten.
    fn start(&mut self, window: &str, out: &mut Vec<Command>) {
        let Some(c) = self.consent.take() else {
            return;
        };
        if !c.ticked {
            self.consent = Some(c);
            return;
        }
        let count = |t: &str| positions(t).map_or(0, |p| p.len());
        let snapshot = Snapshot {
            target: c.plan.target.clone(),
            head: c.plan.head.clone(),
            body: c.plan.body.clone(),
            attack: c.plan.attack,
            positions: count(&c.plan.head) + count(&c.plan.body),
        };
        self.run = Some(Run::new(c.host.clone(), snapshot));
        out.push(Command::Intruder(IntruderCommand::Start {
            window: window.to_string(),
            plan: c.plan,
            consent: IntruderConsent {
                hosts: vec![c.host],
                owner_confirmed: c.ticked,
                expected_requests: c.requests,
            },
        }));
    }

    /// Stop: the core ends the run and says so in its last event.
    pub fn stop(&mut self, window: &str, out: &mut Vec<Command>) {
        if let Some(r) = &mut self.run
            && r.running()
            && !r.stopping
        {
            r.stopping = true;
            out.push(Command::Intruder(IntruderCommand::Stop {
                window: window.to_string(),
            }));
        }
    }

    /// An `IntruderProgress` event the view gave this tab.
    pub fn on_progress(&mut self, e: &Event) {
        let Event::IntruderProgress {
            run,
            rows,
            sent,
            total,
            done,
            stopped,
            ..
        } = e
        else {
            return;
        };
        let Some(r) = &mut self.run else {
            return;
        };
        if *run == 0 {
            // A refused start.
            r.done = true;
            r.stopped = Some(format!(
                "Not started: {}",
                plain(stopped.as_deref().unwrap_or("refused"))
            ));
            return;
        }
        r.id = Some(*run);
        r.sent = *sent;
        r.total = *total;
        r.add_rows(rows);
        if *done {
            r.done = true;
            r.stopped = stopped.as_deref().map(plain);
        }
    }

    /// Intruder mode's toolbar: Back to Repeater, Add §, Clear § and the
    /// position count; whether Back was clicked.
    pub fn toolbar_ui(&mut self, ui: &mut Ui, editor: &mut RawEditor, editor_id: Id) -> bool {
        let p = theme::palette_of(ui);
        // Add § works on the field that had the focus last.
        match ui.memory(|m| m.focused()) {
            Some(f) if f == RawEditor::head_id(editor_id) => self.last_field = Some(Field::Head),
            Some(f) if f == RawEditor::body_id(editor_id) => self.last_field = Some(Field::Body),
            _ => {}
        }
        let mut back = false;
        let mut add = false;
        let mut clear = false;
        let running = self.running();
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!running, Button::new(BACK)).clicked() {
                back = true;
            }
            if ui
                .button(ADD_MARK)
                .on_hover_text("Mark the selected text as a position")
                .clicked()
            {
                add = true;
            }
            if ui
                .button(CLEAR_MARKS)
                .on_hover_text("Remove every position marker")
                .clicked()
            {
                clear = true;
            }
            let count = |t: &str| positions(t).map(|p| p.len());
            let body = editor.body.as_deref().unwrap_or_default();
            match (count(&editor.head), count(body)) {
                (Ok(h), Ok(b)) => muted(
                    ui,
                    match h + b {
                        1 => "1 position".to_string(),
                        n => format!("{n} positions"),
                    },
                ),
                (Err(e), _) => {
                    ui.label(RichText::new(format!("Head: {e}")).color(p.bad_text));
                }
                (_, Err(e)) => {
                    ui.label(RichText::new(format!("Body: {e}")).color(p.bad_text));
                }
            }
        });
        if add {
            self.add_mark(ui.ctx(), editor, editor_id);
        }
        if clear {
            editor.head = without_marks(&editor.head);
            if let Some(b) = &mut editor.body {
                *b = without_marks(b);
            }
        }
        if running {
            muted(ui, "Stop the run to go back to the Repeater.");
        }
        if back {
            // Nothing asked is kept.
            self.consent = None;
            self.after_count = None;
        }
        back
    }

    /// Add §: wraps the selection of the field used last.
    fn add_mark(&mut self, ctx: &egui::Context, editor: &mut RawEditor, editor_id: Id) {
        let (field, text) = match (self.last_field, &mut editor.body) {
            (Some(Field::Head), _) => (RawEditor::head_id(editor_id), &mut editor.head),
            (Some(Field::Body), Some(b)) => (RawEditor::body_id(editor_id), b),
            _ => {
                self.problem = Some(SELECT_FIRST.into());
                return;
            }
        };
        let Some(mut state) = TextEdit::load_state(ctx, field) else {
            self.problem = Some(SELECT_FIRST.into());
            return;
        };
        let Some(range) = state.cursor.char_range() else {
            self.problem = Some(SELECT_FIRST.into());
            return;
        };
        let inner = add_marker(
            text,
            range.secondary.index.into()..range.primary.index.into(),
        );
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::two(
                egui::text::CCursor::new(inner.start),
                egui::text::CCursor::new(inner.end),
            )));
        state.store(ctx, field);
        self.problem = None;
    }

    /// The settings, Start…, the dialog, the running line and the results.
    /// `request`: the tab's target, head and body; `other_runs`: another
    /// tab of the window runs an attack.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        (window, tab): (&str, u64),
        request: (&str, &str, &str),
        other_runs: bool,
        out: &mut Vec<Command>,
    ) {
        let p = theme::palette_of(ui);
        self.send_count(window, out);
        self.settings_ui(ui, (window, tab));
        let can_start = !self.running() && !other_runs && !self.asking() && !self.counting();
        let mut ask = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(can_start, Button::new(START_ASK))
                .on_hover_text("Check the plan, then confirm the target before the run")
                .clicked()
            {
                ask = true;
            }
            if other_runs && !self.running() && !self.asking() {
                muted(ui, OTHER_TAB_RUNS);
            }
        });
        if ask {
            let (target, head, body) = request;
            self.ask(target, head, body);
            self.send_count(window, out);
        }
        if self.after_count.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, COUNTING);
            });
        }
        if let Some(why) = &self.problem {
            ui.add(Label::new(RichText::new(why.as_str()).color(p.bad_text)).wrap());
        }
        self.consent_ui(ui, window, other_runs, out);
        self.run_line_ui(ui, window, out);
        self.results_ui(ui, (window, tab));
    }

    /// Attack type, payloads, rate and sends at once (fixed while a run
    /// is on).
    fn settings_ui(&mut self, ui: &mut Ui, (window, tab): (&str, u64)) {
        // Fixed while a run is on or the dialog asks (the dialog names
        // them).
        let off = self.running() || self.asking();
        ui.add_enabled_ui(!off, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Attack");
                ui.radio_value(&mut self.attack, Attack::Sniper, "Sniper");
                muted(ui, "one position at a time");
                ui.radio_value(&mut self.attack, Attack::BatteringRam, "Battering ram");
                muted(ui, "the same payload everywhere");
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Payloads");
                ui.selectable_value(&mut self.source, Source::List, "List");
                ui.selectable_value(&mut self.source, Source::Numbers, "Numbers");
                ui.selectable_value(&mut self.source, Source::File, "File");
            });
            match self.source {
                Source::List => {
                    ui.add(
                        TextEdit::multiline(&mut self.list)
                            .id(Id::unique(("intruder-list", window, tab)))
                            .font(egui::TextStyle::Monospace)
                            .hint_text("One payload per line")
                            .desired_rows(3)
                            .desired_width(f32::INFINITY),
                    );
                }
                Source::Numbers => {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("From");
                        ui.add(egui::DragValue::new(&mut self.from));
                        ui.label("To");
                        ui.add(egui::DragValue::new(&mut self.to));
                        ui.label("Step");
                        ui.add(egui::DragValue::new(&mut self.step));
                    });
                }
                Source::File => {
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .button("Load file…")
                            .on_hover_text("A text file of at most 1 MiB, one payload per line")
                            .clicked()
                        {
                            self.want_file = true;
                        }
                        match &self.file {
                            Some(f) => {
                                let name = f
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default();
                                muted(ui, sanitize_line(&truncate(&name, NAME_CHARS), false));
                            }
                            None => muted(ui, "No file chosen"),
                        }
                        match &self.count {
                            Some(Count::Wanted(_) | Count::Counting(_)) => muted(ui, COUNTING),
                            Some(Count::Counted(_, Ok(1))) => muted(ui, "1 payload"),
                            Some(Count::Counted(_, Ok(n))) => muted(ui, format!("{n} payloads")),
                            Some(Count::Counted(_, Err(why))) => {
                                let p = theme::palette_of(ui);
                                ui.label(RichText::new(plain(why)).color(p.bad_text));
                            }
                            None => {}
                        }
                    });
                }
            }
            ui.horizontal_wrapped(|ui| {
                ui.label("Rate");
                ui.add(
                    egui::DragValue::new(&mut self.rate)
                        .range(1..=MAX_RATE)
                        .suffix(" per second"),
                );
                ui.label("At once");
                ui.add(egui::DragValue::new(&mut self.concurrency).range(1..=MAX_CONCURRENCY));
            });
        });
    }

    /// The consent dialog, while it asks.
    fn consent_ui(&mut self, ui: &mut Ui, window: &str, other_runs: bool, out: &mut Vec<Command>) {
        let Some(c) = &mut self.consent else {
            return;
        };
        let p = theme::palette_of(ui);
        let mut answer = None;
        egui::Frame::new()
            .fill(p.elevated)
            .stroke(egui::Stroke::new(1.0, p.warn))
            .corner_radius(theme::card_radius())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(Label::new(RichText::new(c.line.as_str()).strong()).wrap());
                ui.add(Label::new(RichText::new(CONSENT_NOTE).color(p.warn_text)).wrap());
                ui.checkbox(&mut c.ticked, CONSENT_BOX);
                ui.horizontal_wrapped(|ui| {
                    if primary_button(ui, c.ticked && !other_runs, START).clicked() {
                        answer = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        answer = Some(false);
                    }
                    if other_runs {
                        ui.label(RichText::new(OTHER_TAB_RUNS).color(p.warn_text));
                    } else if !c.ticked {
                        muted(ui, "Tick the box to start.");
                    }
                });
            });
        match answer {
            Some(true) if !other_runs => self.start(window, out),
            Some(false) => self.consent = None,
            _ => {}
        }
    }

    /// The coloured line while a run is on (with Stop), or how the last
    /// one ended.
    fn run_line_ui(&mut self, ui: &mut Ui, window: &str, out: &mut Vec<Command>) {
        let Some(r) = &self.run else {
            return;
        };
        let p = theme::palette_of(ui);
        if r.running() {
            let line = if r.stopping {
                format!("Intruder is stopping · {} of {}", r.sent, r.total)
            } else if r.id.is_none() {
                format!("Intruder is starting to send to {}", r.host)
            } else {
                format!(
                    "Intruder is sending to {} · {} of {}",
                    r.host, r.sent, r.total
                )
            };
            let stopping = r.stopping;
            let mut stop = false;
            egui::Frame::new()
                .fill(p.warn.gamma_multiply(0.18))
                .stroke(egui::Stroke::new(1.0, p.warn))
                .corner_radius(theme::card_radius())
                .inner_margin(egui::Margin::symmetric(10, 4))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(line).color(p.warn_text).strong());
                        if ui
                            .add_enabled(!stopping, Button::new("Stop"))
                            .on_hover_text("Stop the run (requests in flight are dropped)")
                            .clicked()
                        {
                            stop = true;
                        }
                        ui.spinner();
                    });
                });
            if stop {
                self.stop(window, out);
            }
            return;
        }
        let tally = format!("{} of {} sent", r.sent, r.total);
        match &r.stopped {
            Some(why) if why.starts_with("Not started") => {
                ui.add(Label::new(RichText::new(why.as_str()).color(p.bad_text)).wrap());
            }
            Some(why) if why == RUN_STOPPED => muted(ui, format!("Stopped · {tally}")),
            Some(why) => {
                let text = RichText::new(format!("{why} · {tally}")).color(p.bad_text);
                ui.add(Label::new(text).wrap());
            }
            None => muted(ui, format!("Finished · {tally}")),
        }
    }

    /// The results table, Send to Repeater and the picked row's preview.
    fn results_ui(&mut self, ui: &mut Ui, (window, tab): (&str, u64)) {
        let Some(r) = &mut self.run else {
            return;
        };
        if r.rows.is_empty() {
            return;
        }
        let mut send = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(r.picked.is_some(), Button::new(SEND_ROW))
                .on_hover_text("Open the picked result's request in a new Repeater tab")
                .clicked()
            {
                send = true;
            }
            if r.picked.is_none() {
                muted(ui, "Pick a result to see it or send it to the Repeater.");
            }
            muted(ui, format!("{} results", r.rows.len()));
        });
        let preview_height = if r.picked.is_some() { 160.0 } else { 0.0 };
        let height = (ui.available_height() - preview_height - 30.0).max(120.0);
        let fit = table::fit(ui, &RESULT_COLUMNS);
        let spec = Spec {
            id: Id::unique(("intruder-results", window, tab)),
            columns: &RESULT_COLUMNS,
            fit: &fit,
            sort: Some((r.sort.0.index(), r.sort.1)),
            rows: r.order.len(),
            keyboard: false,
            scroll_top: false,
            scroll_bottom: false,
            scroll_row: None,
        };
        let mut menu_send = None;
        let (rows, scores, order, nav) = (&r.rows, &r.scores, &r.order, &mut r.nav);
        let shown = ui
            .allocate_ui(vec2(ui.available_width(), height), |ui| {
                let mut menu = |ui: &mut Ui, at: usize| {
                    if ui.button(SEND_ROW).clicked() {
                        menu_send = Some(at);
                        ui.close();
                    }
                };
                table::show_with_menu(
                    ui,
                    &spec,
                    nav,
                    |ui, at, col| {
                        let Some(row) = order.get(at).and_then(|&i| rows.get(i)) else {
                            return;
                        };
                        let text = match col {
                            0 => (row.n + 1).to_string(),
                            1 => sanitize_line(&truncate(&row.payload, PAYLOAD_CHARS), false),
                            2 => match (row.status, &row.error) {
                                (Some(s), _) => s.to_string(),
                                (None, Some(e)) if e.starts_with("Not sent") => "Not sent".into(),
                                _ => "Error".into(),
                            },
                            3 => row.len.to_string(),
                            4 => row.ms.to_string(),
                            _ => {
                                let i = order.get(at).copied().unwrap_or(usize::MAX);
                                anomaly_text(scores.get(i).copied().unwrap_or(0))
                            }
                        };
                        ui.add(Label::new(mono(text)).truncate());
                    },
                    |_, _| None::<String>,
                    Some(&mut menu),
                )
            })
            .inner;
        if let Some(col) = shown.header_clicked {
            let col = SortCol::of(col);
            r.sort = if r.sort.0 == col {
                (col, !r.sort.1)
            } else {
                // Anomalies, lengths and times start from the biggest.
                let desc = matches!(col, SortCol::Anomaly | SortCol::Length | SortCol::Ms);
                (col, desc)
            };
            r.resort();
        }
        if let Some((at, mods)) = shown.clicked {
            r.nav.click(at, mods);
            r.picked = r.order.get(at).copied();
        }
        if let Some(at) = menu_send {
            r.picked = r.order.get(at).copied();
            r.nav.restore([at].into(), Some(at), Some(at));
            send = true;
        }
        muted(ui, ANOMALY_NOTE);
        if send && let Some(i) = r.picked {
            self.to_repeater = r.expanded(i);
        }
        let Some(i) = r.picked else {
            return;
        };
        if r.preview.as_ref().is_none_or(|(k, _)| *k != i) {
            r.preview = r.rows.get(i).map(|row| (i, preview_lines(row)));
        }
        if let Some((_, lines)) = &r.preview {
            let p = theme::palette_of(ui);
            ScrollArea::vertical()
                .id_salt(("intruder-preview", window, tab))
                .max_height(preview_height)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (k, line) in lines.iter().enumerate() {
                        let text = RichText::new(line.as_str()).monospace();
                        let text = if k == 0 { text.color(p.muted) } else { text };
                        ui.add(Label::new(text).wrap());
                    }
                });
        }
    }
}

/// One line of untrusted text, plain and cut.
fn plain(text: &str) -> String {
    sanitize_line(&truncate(text, LINE_CHARS), false)
}

/// The picked row's preview: a facts line, the error and hash, then at
/// most [`PREVIEW_BYTES`] of the body as plain text (a binary body: its
/// size).
fn preview_lines(row: &ResultRow) -> Vec<String> {
    let mut lines = vec![format!(
        "Request {} · payload {}",
        row.n + 1,
        sanitize_line(&truncate(&row.payload, PAYLOAD_CHARS), false)
    )];
    if let Some(e) = &row.error {
        lines.push(plain(e));
    }
    if let Some(h) = &row.sha256 {
        lines.push(format!("SHA-256 {}", plain(h)));
    }
    let bytes = row
        .preview
        .get(..row.preview.len().min(PREVIEW_BYTES))
        .unwrap_or_default();
    if bytes.is_empty() {
        if row.len > 0 {
            lines.push("The preview isn't kept".into());
        }
    } else if is_text(bytes) {
        let text = match std::str::from_utf8(bytes) {
            Ok(t) => t,
            Err(e) => std::str::from_utf8(bytes.get(..e.valid_up_to()).unwrap_or_default())
                .unwrap_or_default(),
        };
        lines.extend(plain_body(text).split('\n').map(str::to_owned));
        if row.len > bytes.len() as u64 {
            lines.push(format!(
                "Showing the first {} of {} bytes",
                bytes.len(),
                row.len
            ));
        }
    } else {
        lines.push(format!("Binary body, {} bytes", row.len));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::repeater::RepeaterView;
    use crate::panels::table;
    use aemu_core::{Command, Event, IntruderCommand, ResultRow};

    const TARGET: &str = "https://api.test";
    const HOST: &str = "api.test:443";
    const HEAD: &str = "GET /items?id=§42§ HTTP/1.1\r\nHost: api.test\r\n";

    fn at(drawn: &[(String, egui::Rect)], label: &str) -> egui::Pos2 {
        drawn
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {drawn:?}"))
            .1
            .center()
    }

    fn has(drawn: &[(String, egui::Rect)], text: &str) -> bool {
        drawn.iter().any(|(t, _)| t == text)
    }

    fn one(
        ctx: &egui::Context,
        v: &mut RepeaterView,
        events: Vec<egui::Event>,
        out: &mut Vec<Command>,
    ) -> Vec<(String, egui::Rect)> {
        let input = table::testing::input((1200.0, 1600.0), events);
        let mut output = ctx.run_ui(input, |ui| v.ui(ui, "dev", out));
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

    /// Two passes (layout settles); the texts of the second.
    fn draw(ctx: &egui::Context, v: &mut RepeaterView) -> Vec<(String, egui::Rect)> {
        let mut out = vec![];
        one(ctx, v, vec![], &mut out);
        one(ctx, v, vec![], &mut out)
    }

    /// Clicks the text `label`; the commands and the texts after.
    fn click(
        ctx: &egui::Context,
        v: &mut RepeaterView,
        label: &str,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let drawn = draw(ctx, v);
        let [down, up] = table::testing::click_at(at(&drawn, label));
        let mut out = vec![];
        one(ctx, v, down, &mut out);
        one(ctx, v, up, &mut out);
        let drawn = one(ctx, v, vec![], &mut out);
        (out, drawn)
    }

    /// A view with one tab on [`TARGET`] with [`HEAD`], in Intruder mode
    /// with the list `a`, `b`, `c`.
    fn attack_view(ctx: &egui::Context) -> RepeaterView {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        let t = v.open_tab_mut().unwrap();
        t.target = TARGET.into();
        t.editor.head = HEAD.into();
        click(ctx, &mut v, ATTACK);
        let t = v.open_tab_mut().unwrap();
        assert!(t.attacking, "Attack… switches to Intruder mode");
        t.intruder.list = "a\nb\nc\n".into();
        v
    }

    /// Ticks the consent box and clicks Start: the Start command.
    fn confirm(ctx: &egui::Context, v: &mut RepeaterView) -> Command {
        click(ctx, v, CONSENT_BOX);
        let (out, _) = click(ctx, v, START);
        let [cmd] = <[Command; 1]>::try_from(out).expect("one command");
        cmd
    }

    fn progress(run: u64, rows: Vec<ResultRow>, sent: usize, total: usize, done: bool) -> Event {
        Event::IntruderProgress {
            window: "dev".into(),
            run,
            rows,
            sent,
            total,
            done,
            stopped: None,
        }
    }

    fn row(n: usize, payload: &str, status: u16, len: u64) -> ResultRow {
        ResultRow {
            n,
            payload: payload.into(),
            status: Some(status),
            len,
            ms: 10,
            error: None,
            sha256: None,
            preview: b"{\"ok\":true}".to_vec(),
        }
    }

    #[test]
    fn add_marker_wraps_the_selection() {
        let mut s = String::from("GET /?id=42 HTTP/1.1");
        let r = add_marker(&mut s, 9..11);
        assert_eq!(s, "GET /?id=§42§ HTTP/1.1");
        assert_eq!(r, 10..12, "the selection stays on the value");
        // Reversed ends and non-ASCII text count characters, not bytes.
        let mut s = String::from("å=öö&x");
        add_marker(&mut s, Range { start: 4, end: 2 });
        assert_eq!(s, "å=§öö§&x");
        // An empty selection puts an empty position at the cursor.
        let mut s = String::from("ab");
        add_marker(&mut s, 1..1);
        assert_eq!(s, "a§§b");
        // Past the end goes to the end.
        let mut s = String::from("ab");
        add_marker(&mut s, 1..9);
        assert_eq!(s, "a§b§");

        // In the tab: Add § wraps the head's selection.
        let ctx = egui::Context::default();
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        let t = v.open_tab_mut().unwrap();
        t.target = TARGET.into();
        t.editor.head = "GET /?id=42 HTTP/1.1\r\n".into();
        let id = t.id;
        click(&ctx, &mut v, ATTACK);
        draw(&ctx, &mut v);
        let field = crate::panels::rawedit::RawEditor::head_id(egui::Id::unique((
            "repeater-editor",
            "dev",
            id,
        )));
        let mut state = egui::TextEdit::load_state(&ctx, field).unwrap_or_default();
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::two(
                egui::text::CCursor::new(9),
                egui::text::CCursor::new(11),
            )));
        state.store(&ctx, field);
        ctx.memory_mut(|m| m.request_focus(field));
        draw(&ctx, &mut v);
        let (_, drawn) = click(&ctx, &mut v, ADD_MARK);
        assert_eq!(
            v.open_tab().unwrap().editor.head,
            "GET /?id=§42§ HTTP/1.1\r\n"
        );
        assert!(has(&drawn, "1 position"), "{drawn:?}");
        // Clear § takes every marker out.
        click(&ctx, &mut v, CLEAR_MARKS);
        assert_eq!(
            v.open_tab().unwrap().editor.head,
            "GET /?id=42 HTTP/1.1\r\n"
        );
    }

    #[test]
    fn start_is_off_until_consent_is_ticked() {
        let ctx = egui::Context::default();
        let mut v = attack_view(&ctx);
        let (out, drawn) = click(&ctx, &mut v, START_ASK);
        assert!(out.is_empty(), "Start… only asks: {out:?}");
        assert!(has(&drawn, CONSENT_BOX), "{drawn:?}");
        // Start is off: clicking it sends nothing.
        let (out, drawn) = click(&ctx, &mut v, START);
        assert!(out.is_empty(), "{out:?}");
        assert!(has(&drawn, CONSENT_BOX), "still asking");
        // Ticked, Start starts the run with the consent.
        let cmd = confirm(&ctx, &mut v);
        let Command::Intruder(IntruderCommand::Start {
            window,
            plan,
            consent,
        }) = cmd
        else {
            panic!("{cmd:?}");
        };
        assert_eq!(window, "dev");
        assert!(consent.owner_confirmed);
        assert_eq!(consent.hosts, vec![HOST.to_string()]);
        assert_eq!(plan.target, TARGET);
        assert_eq!(plan.head, HEAD);
        assert_eq!(
            plan.payloads,
            aemu_core::Payloads::List(vec!["a".into(), "b".into(), "c".into()])
        );
        assert_eq!(plan.rate, aemu_core::DEFAULT_RATE);
        assert_eq!(plan.concurrency, aemu_core::DEFAULT_CONCURRENCY);
        // Cancel closes the dialog without a command.
        let mut v = attack_view(&ctx);
        click(&ctx, &mut v, START_ASK);
        let (out, drawn) = click(&ctx, &mut v, "Cancel");
        assert!(out.is_empty());
        assert!(!has(&drawn, CONSENT_BOX), "{drawn:?}");
    }

    #[test]
    fn consent_names_host_count_and_rate() {
        let ctx = egui::Context::default();
        let mut v = attack_view(&ctx);
        // Two positions × three payloads, Sniper, 5 per second.
        let t = v.open_tab_mut().unwrap();
        t.editor.body = Some("q=§x§".into());
        t.intruder.rate = 5;
        let (_, drawn) = click(&ctx, &mut v, START_ASK);
        assert!(
            has(&drawn, "Send 6 requests to api.test:443 at 5 per second."),
            "{drawn:?}"
        );
        assert!(
            has(
                &drawn,
                "Only test systems you own or have permission to test."
            ),
            "{drawn:?}"
        );
        click(&ctx, &mut v, "Cancel");
        // The host comes from the Target field, never from the head.
        let t = v.open_tab_mut().unwrap();
        t.target = "http://10.0.2.2:8080".into();
        t.editor.head = "GET /§a§ HTTP/1.1\r\nHost: other.test\r\n".into();
        t.editor.body = Some(String::new());
        t.intruder.attack = aemu_core::Attack::BatteringRam;
        t.intruder.rate = 2;
        let (_, drawn) = click(&ctx, &mut v, START_ASK);
        assert!(
            has(&drawn, "Send 3 requests to 10.0.2.2:8080 at 2 per second."),
            "{drawn:?}"
        );
        let Command::Intruder(IntruderCommand::Start { consent, .. }) = confirm(&ctx, &mut v)
        else {
            panic!()
        };
        assert_eq!(consent.hosts, vec!["10.0.2.2:8080".to_string()]);
        // A plan that can't run is said instead of asking.
        let mut v = attack_view(&ctx);
        v.open_tab_mut().unwrap().intruder.list = String::new();
        let (out, drawn) = click(&ctx, &mut v, START_ASK);
        assert!(out.is_empty());
        assert!(!has(&drawn, CONSENT_BOX));
        assert!(has(&drawn, "Add at least one payload"), "{drawn:?}");
    }

    #[test]
    fn consent_is_asked_every_run() {
        let ctx = egui::Context::default();
        let mut v = attack_view(&ctx);
        click(&ctx, &mut v, START_ASK);
        confirm(&ctx, &mut v);
        v.on_event("dev", &progress(3, vec![], 3, 3, true));
        // The next run asks again, with the box clear.
        let (out, drawn) = click(&ctx, &mut v, START_ASK);
        assert!(out.is_empty());
        assert!(has(&drawn, CONSENT_BOX), "{drawn:?}");
        let (out, _) = click(&ctx, &mut v, START);
        assert!(out.is_empty(), "the box starts clear: {out:?}");
        assert!(matches!(
            confirm(&ctx, &mut v),
            Command::Intruder(IntruderCommand::Start { .. })
        ));
        // A cancelled dialog isn't remembered either.
        v.on_event("dev", &progress(4, vec![], 3, 3, true));
        click(&ctx, &mut v, START_ASK);
        click(&ctx, &mut v, CONSENT_BOX);
        click(&ctx, &mut v, "Cancel");
        click(&ctx, &mut v, START_ASK);
        let (out, _) = click(&ctx, &mut v, START);
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn results_sort_by_anomaly() {
        let ctx = egui::Context::default();
        let mut v = attack_view(&ctx);
        click(&ctx, &mut v, START_ASK);
        confirm(&ctx, &mut v);
        let rows = vec![
            row(0, "a", 200, 1000),
            row(1, "b", 500, 1000),
            row(2, "c", 200, 1000),
            row(3, "d", 404, 5000),
            row(4, "e", 200, 1000),
        ];
        v.on_event("dev", &progress(9, rows, 5, 5, true));
        let drawn = draw(&ctx, &mut v);
        // Dots and the number, both as text.
        assert!(has(&drawn, "●●● 3"), "{drawn:?}");
        assert!(has(&drawn, "●●○ 2"), "{drawn:?}");
        assert!(has(&drawn, "○○○ 0"), "{drawn:?}");
        let t = v.open_tab().unwrap();
        assert_eq!(t.intruder.shown_order(), vec![0, 1, 2, 3, 4]);
        // The Anomaly title sorts, most anomalous first.
        click(&ctx, &mut v, "Anomaly");
        let order = v.open_tab().unwrap().intruder.shown_order();
        assert_eq!(order, vec![3, 1, 0, 2, 4]);
        // Drawing doesn't sort again; new rows do.
        let sorts = v.open_tab().unwrap().intruder.sorts();
        draw(&ctx, &mut v);
        draw(&ctx, &mut v);
        assert_eq!(v.open_tab().unwrap().intruder.sorts(), sorts);
        // Clicked again: least anomalous first.
        click(&ctx, &mut v, "Anomaly");
        let order = v.open_tab().unwrap().intruder.shown_order();
        assert_eq!(order.first(), Some(&0));
        assert_eq!(order.last(), Some(&3));
    }

    #[test]
    fn running_line_shows_and_stop_sends_stop() {
        let ctx = egui::Context::default();
        let mut v = attack_view(&ctx);
        click(&ctx, &mut v, START_ASK);
        confirm(&ctx, &mut v);
        v.on_event("dev", &progress(7, vec![], 120, 400, false));
        let drawn = draw(&ctx, &mut v);
        let line = "Intruder is sending to api.test:443 · 120 of 400";
        assert!(has(&drawn, line), "{drawn:?}");
        // Another window's progress is not this one's.
        v.on_event(
            "dev",
            &Event::IntruderProgress {
                window: "other".into(),
                run: 7,
                rows: vec![],
                sent: 399,
                total: 400,
                done: false,
                stopped: None,
            },
        );
        assert!(has(&draw(&ctx, &mut v), line));
        let (out, _) = click(&ctx, &mut v, "Stop");
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intruder(IntruderCommand::Stop { window })] if window == "dev"
            ),
            "{out:?}"
        );
        // The run's last event ends the line.
        v.on_event(
            "dev",
            &Event::IntruderProgress {
                window: "dev".into(),
                run: 7,
                rows: vec![],
                sent: 121,
                total: 400,
                done: true,
                stopped: Some(aemu_core::RUN_STOPPED.into()),
            },
        );
        let drawn = draw(&ctx, &mut v);
        assert!(!has(&drawn, line), "{drawn:?}");
        assert!(has(&drawn, "Stopped · 121 of 400 sent"), "{drawn:?}");
        // A refused start says why.
        click(&ctx, &mut v, START_ASK);
        confirm(&ctx, &mut v);
        v.on_event(
            "dev",
            &Event::IntruderProgress {
                window: "dev".into(),
                run: 0,
                rows: vec![],
                sent: 0,
                total: 0,
                done: true,
                stopped: Some("At most 2 attacks run at once; stop one first".into()),
            },
        );
        let drawn = draw(&ctx, &mut v);
        assert!(
            has(
                &drawn,
                "Not started: At most 2 attacks run at once; stop one first"
            ),
            "{drawn:?}"
        );
    }

    #[test]
    fn send_row_to_repeater_fills_a_tab() {
        let ctx = egui::Context::default();
        let mut v = attack_view(&ctx);
        // Two positions, so the second half of the rows is the body's.
        v.open_tab_mut().unwrap().editor.body = Some("q=§x§".into());
        click(&ctx, &mut v, START_ASK);
        confirm(&ctx, &mut v);
        let rows = vec![row(0, "a", 200, 10), row(4, "b", 200, 10)];
        v.on_event("dev", &progress(5, rows, 2, 6, false));
        // The row is picked, then sent.
        click(&ctx, &mut v, "b");
        click(&ctx, &mut v, SEND_ROW);
        assert_eq!(v.tab_count(), 2);
        let t = v.open_tab().unwrap();
        assert!(!t.attacking, "the new tab is a Repeater tab");
        assert_eq!(t.target, TARGET);
        assert_eq!(
            t.editor.head,
            "GET /items?id=42 HTTP/1.1\r\nHost: api.test\r\n"
        );
        assert_eq!(t.editor.body.as_deref(), Some("q=b"));
    }

    fn counted(path: &std::path::Path, result: Result<usize, String>) -> Event {
        Event::IntruderFileCounted {
            window: "dev".into(),
            path: aemu_core::PayloadFile(path.to_path_buf()),
            result,
        }
    }

    #[test]
    fn file_payload_consent_names_the_counted_requests() {
        let ctx = egui::Context::default();
        let mut v = attack_view(&ctx);
        let tab = v.open_tab().unwrap().id;
        let path = std::path::PathBuf::from("/data/payloads.txt");
        v.payload_file_chosen(tab, Some(path.clone()));
        // Picking a file counts it.
        let mut out = vec![];
        one(&ctx, &mut v, vec![], &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intruder(IntruderCommand::CountFile { window, path: p })]
                    if window == "dev" && p.0 == path
            ),
            "{out:?}"
        );
        let drawn = draw(&ctx, &mut v);
        assert!(has(&drawn, COUNTING), "{drawn:?}");
        v.on_event("dev", &counted(&path, Ok(7)));
        assert!(has(&draw(&ctx, &mut v), "7 payloads"));
        // Start… counts again and asks only when the count is known.
        let (out, drawn) = click(&ctx, &mut v, START_ASK);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intruder(IntruderCommand::CountFile { .. })]
            ),
            "{out:?}"
        );
        assert!(has(&drawn, COUNTING), "{drawn:?}");
        assert!(!has(&drawn, CONSENT_BOX), "no dialog before the count");
        // Another file's answer isn't this one's.
        v.on_event("dev", &counted(std::path::Path::new("/other"), Ok(1)));
        assert!(!has(&draw(&ctx, &mut v), CONSENT_BOX));
        v.on_event("dev", &counted(&path, Ok(3)));
        let drawn = draw(&ctx, &mut v);
        assert!(
            has(&drawn, "Send 3 requests to api.test:443 at 2 per second."),
            "{drawn:?}"
        );
        let Command::Intruder(IntruderCommand::Start { consent, plan, .. }) = confirm(&ctx, &mut v)
        else {
            panic!()
        };
        assert_eq!(consent.expected_requests, 3);
        assert_eq!(plan.payloads, aemu_core::Payloads::File(path.clone()));
        // A file that can't be used says why, with no dialog.
        v.on_event("dev", &progress(2, vec![], 3, 3, true));
        click(&ctx, &mut v, START_ASK);
        v.on_event(
            "dev",
            &counted(&path, Err("The payload file is larger than 1 MiB".into())),
        );
        let drawn = draw(&ctx, &mut v);
        assert!(!has(&drawn, CONSENT_BOX));
        assert!(
            drawn
                .iter()
                .any(|(t, _)| t.contains("The payload file is larger than 1 MiB")),
            "{drawn:?}"
        );
    }

    /// Two tabs in Intruder mode; the first one's run started (as run
    /// `run`), the second open.
    fn two_tabs(ctx: &egui::Context, run: u64) -> (RepeaterView, u64, u64) {
        let mut v = attack_view(ctx);
        let a = v.open_tab().unwrap().id;
        click(ctx, &mut v, START_ASK);
        confirm(ctx, &mut v);
        v.on_event("dev", &progress(run, vec![], 0, 3, false));
        v.new_tab().unwrap();
        let t = v.open_tab_mut().unwrap();
        t.target = TARGET.into();
        t.editor.head = HEAD.into();
        let b = t.id;
        click(ctx, &mut v, ATTACK);
        v.open_tab_mut().unwrap().intruder.list = "x\n".into();
        (v, a, b)
    }

    #[test]
    fn second_tab_cannot_start_while_another_runs() {
        let ctx = egui::Context::default();
        // A dialog left open in the second tab before the first one ran.
        let mut v = attack_view(&ctx);
        v.new_tab().unwrap();
        let t = v.open_tab_mut().unwrap();
        t.target = TARGET.into();
        t.editor.head = HEAD.into();
        click(&ctx, &mut v, ATTACK);
        v.open_tab_mut().unwrap().intruder.list = "x\n".into();
        click(&ctx, &mut v, START_ASK);
        click(&ctx, &mut v, CONSENT_BOX);
        // The first tab starts a run.
        v.show_tab(0);
        click(&ctx, &mut v, START_ASK);
        confirm(&ctx, &mut v);
        // Back in the second tab, its Start is off, with the reason shown.
        v.show_tab(1);
        let drawn = draw(&ctx, &mut v);
        assert!(has(&drawn, OTHER_TAB_RUNS), "{drawn:?}");
        let (out, _) = click(&ctx, &mut v, START);
        assert!(out.is_empty(), "{out:?}");
        // And Start… too.
        click(&ctx, &mut v, "Cancel");
        let (out, drawn) = click(&ctx, &mut v, START_ASK);
        assert!(out.is_empty(), "{out:?}");
        assert!(!has(&drawn, CONSENT_BOX), "{drawn:?}");
        assert!(has(&drawn, OTHER_TAB_RUNS), "{drawn:?}");
        // No Stop here: the run is the first tab's.
        assert!(!has(&drawn, "Stop"), "{drawn:?}");
    }

    #[test]
    fn progress_goes_only_to_the_owning_tab() {
        let ctx = egui::Context::default();
        let (mut v, a, b) = two_tabs(&ctx, 5);
        v.on_event("dev", &progress(5, vec![row(0, "a", 200, 1)], 1, 3, false));
        assert_eq!(v.tab(a).unwrap().intruder.progress(), Some((1, 3)));
        assert_eq!(v.tab(b).unwrap().intruder.progress(), None);
        // A refusal or a new run's event doesn't reach the other tab either.
        v.on_event("dev", &progress(0, vec![], 0, 0, true));
        v.on_event("dev", &progress(6, vec![], 2, 9, false));
        assert_eq!(v.tab(b).unwrap().intruder.progress(), None);
        // The run ends; the second tab starts the next one.
        v.on_event("dev", &progress(5, vec![], 3, 3, true));
        click(&ctx, &mut v, START_ASK);
        confirm(&ctx, &mut v);
        // A late event of the old run goes nowhere; the new run's to b.
        v.on_event("dev", &progress(5, vec![], 1, 3, false));
        assert_eq!(v.tab(b).unwrap().intruder.progress(), Some((0, 0)));
        assert_eq!(v.tab(a).unwrap().intruder.progress(), Some((3, 3)));
        v.on_event("dev", &progress(7, vec![], 1, 1, false));
        assert_eq!(v.tab(b).unwrap().intruder.progress(), Some((1, 1)));
        assert_eq!(v.tab(a).unwrap().intruder.progress(), Some((3, 3)));
    }

    #[test]
    fn closing_the_owning_tab_stops_the_run() {
        let ctx = egui::Context::default();
        let (mut v, a, _) = two_tabs(&ctx, 5);
        let mut out = vec![];
        v.close_tab(a, "dev", &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intruder(IntruderCommand::Stop { window })] if window == "dev"
            ),
            "{out:?}"
        );
        // The remaining tab may start now.
        let (out, drawn) = click(&ctx, &mut v, START_ASK);
        assert!(out.is_empty());
        assert!(has(&drawn, CONSENT_BOX), "{drawn:?}");
        assert!(!has(&drawn, OTHER_TAB_RUNS), "{drawn:?}");
    }
}
