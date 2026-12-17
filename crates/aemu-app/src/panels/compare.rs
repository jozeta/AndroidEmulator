//! The Traffic tab's Compare view: two flows (or two Repeater responses)
//! as text, diffed line by line on a worker thread (`aemu_core::line_diff`).
//! Side by side from [`SIDE_BY_SIDE_FROM`] points of panel width, unified
//! below; ◀ ▶ walk the changes. Removed lines carry `−` and added ones `+`
//! (the colour only repeats it).
//!
//! The texts are made plain in the core (`flow_text`, `response_text`)
//! and drawn as plain monospace labels only.

use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{
    Diff, DiffLine, DiffOp, FlowId, FlowStore, MAX_DIFF_EDITS, MAX_DIFF_LINES, line_diff,
    response_text, sanitize_line, stored_flow_text,
};
use egui::{Button, Label, RichText, ScrollArea, Ui, vec2};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};

/// The panel width (points) from which the two sides show side by side.
pub const SIDE_BY_SIDE_FROM: f32 = 640.0;
/// When the diff would be too large.
pub const TOO_DIFFERENT: &str = "Too different to compare line by line";
/// While the worker compares.
pub const COMPARING: &str = "Comparing…";
/// Both texts are the same.
pub const NO_DIFFERENCES: &str = "No differences";
/// A flow compared is no longer stored.
pub const FLOW_GONE: &str = "One of the flows is no longer stored";
/// The worker couldn't be started.
const NO_WORKER: &str = "Couldn't start comparing; try again";
/// Characters of a title at most.
const TITLE_CHARS: usize = 160;
/// Rows kept above a change scrolled to.
const CONTEXT_ROWS: usize = 2;

/// How the two sides are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    SideBySide,
    Unified,
}

/// The layout for a panel `width` points wide.
pub fn layout_for(width: f32) -> Layout {
    if width >= SIDE_BY_SIDE_FROM {
        Layout::SideBySide
    } else {
        Layout::Unified
    }
}

/// A Repeater response to compare: its head and the body as shown.
#[derive(Clone)]
pub struct ResponseCopy {
    pub head: String,
    pub body: Vec<u8>,
    /// The body was let go to keep the history small (`body` is empty).
    pub dropped: bool,
}

/// The line that stands for a body the Repeater no longer keeps.
pub const BODY_NOT_KEPT: &str = "[body no longer kept]";

/// A Repeater response's text form; a body let go is one marker line.
fn response_copy_text(r: &ResponseCopy, pretty: bool) -> String {
    let mut text = response_text(&r.head, &r.body, pretty);
    if r.dropped {
        text.push_str(BODY_NOT_KEPT);
        text.push('\n');
    }
    text
}

/// What is compared.
#[derive(Clone)]
pub enum CompareSource {
    /// Two flows of a store (the first is the older one).
    Flows {
        store: Arc<FlowStore>,
        a: FlowId,
        b: FlowId,
    },
    /// Two Repeater responses (the earlier first).
    Responses {
        a: Arc<ResponseCopy>,
        b: Arc<ResponseCopy>,
    },
}

/// What the view asks of the Traffic tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareAction {
    Back,
}

/// A row of the side by side layout: a line of each side (either may be
/// missing), and whether it is part of a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SideRow {
    a: Option<usize>,
    b: Option<usize>,
    changed: bool,
}

/// A finished comparison.
struct Ready {
    a: Vec<String>,
    b: Vec<String>,
    shape: Shape,
}

enum Shape {
    Lines {
        unified: Vec<DiffLine>,
        side: Vec<SideRow>,
        /// Where each change starts: its row in each layout.
        changes: Vec<(usize, usize)>,
    },
    TooDifferent {
        a_lines: usize,
        b_lines: usize,
    },
}

impl Ready {
    fn new(a: &str, b: &str, diff: Diff) -> Ready {
        let lines = |t: &str| t.lines().map(str::to_owned).collect::<Vec<_>>();
        match diff {
            // Nothing is drawn but the sizes: the texts aren't kept.
            Diff::TooDifferent { a_lines, b_lines } => Ready {
                a: Vec::new(),
                b: Vec::new(),
                shape: Shape::TooDifferent { a_lines, b_lines },
            },
            Diff::Lines(unified) => {
                let (side, changes) = side_rows(&unified);
                Ready {
                    a: lines(a),
                    b: lines(b),
                    shape: Shape::Lines {
                        unified,
                        side,
                        changes,
                    },
                }
            }
        }
    }
}

/// The side by side rows of `unified`: a run of changes shows its removed
/// lines next to its added ones. Also where each change starts, as
/// (unified row, side row).
fn side_rows(unified: &[DiffLine]) -> (Vec<SideRow>, Vec<(usize, usize)>) {
    let mut side = Vec::with_capacity(unified.len());
    let mut changes = Vec::new();
    let mut i = 0;
    while let Some(line) = unified.get(i) {
        if line.op == DiffOp::Same {
            side.push(SideRow {
                a: line.a,
                b: line.b,
                changed: false,
            });
            i += 1;
            continue;
        }
        let start = i;
        while unified.get(i).is_some_and(|l| l.op != DiffOp::Same) {
            i += 1;
        }
        let run = unified.get(start..i).unwrap_or_default();
        let removed: Vec<usize> = run.iter().filter_map(|l| l.a).collect();
        let added: Vec<usize> = run.iter().filter_map(|l| l.b).collect();
        changes.push((start, side.len()));
        for r in 0..removed.len().max(added.len()) {
            side.push(SideRow {
                a: removed.get(r).copied(),
                b: added.get(r).copied(),
                changed: true,
            });
        }
    }
    (side, changes)
}

/// The comparison's texts and diff (on the worker).
fn compute(source: &CompareSource, pretty: bool) -> Result<Ready, String> {
    let (a, b) = match source {
        CompareSource::Flows { store, a, b } => (
            stored_flow_text(store, *a, pretty).ok_or(FLOW_GONE)?,
            stored_flow_text(store, *b, pretty).ok_or(FLOW_GONE)?,
        ),
        CompareSource::Responses { a, b } => {
            (response_copy_text(a, pretty), response_copy_text(b, pretty))
        }
    };
    let diff = line_diff(&a, &b);
    Ok(Ready::new(&a, &b, diff))
}

enum State {
    Comparing,
    Ready(Box<Ready>),
    Failed(String),
}

type Answer = (u64, Result<Ready, String>);

pub struct CompareView {
    /// What each side is, plain.
    titles: [String; 2],
    source: CompareSource,
    /// Show JSON bodies indented.
    pub pretty: bool,
    /// The comparison asked for last (only its answer is taken).
    token: u64,
    tx: Sender<Answer>,
    rx: Receiver<Answer>,
    state: State,
    /// The change shown (◀ ▶), by number.
    at: Option<usize>,
    /// Scroll to the change shown at the next draw.
    jump: bool,
    /// The shared vertical scroll of the side by side columns.
    offset: f32,
    /// The layout last drawn.
    layout: Layout,
}

impl std::fmt::Debug for CompareView {
    /// Titles only: the texts are network data.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompareView")
            .field("token", &self.token)
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

impl CompareView {
    /// Compares `source` (Pretty JSON on); `titles` name the two sides.
    pub fn new(titles: [String; 2], source: CompareSource) -> CompareView {
        let (tx, rx) = channel();
        let mut v = CompareView {
            titles: titles.map(|t| truncate(&sanitize_line(&t, false), TITLE_CHARS)),
            source,
            pretty: true,
            token: 0,
            tx,
            rx,
            state: State::Comparing,
            at: None,
            jump: false,
            offset: 0.0,
            layout: Layout::Unified,
        };
        v.start();
        v
    }

    /// Starts comparing again on a worker; an older answer is ignored.
    fn start(&mut self) {
        self.token += 1;
        self.state = State::Comparing;
        self.at = None;
        self.offset = 0.0;
        let (token, tx, source, pretty) = (
            self.token,
            self.tx.clone(),
            self.source.clone(),
            self.pretty,
        );
        let spawned = std::thread::Builder::new()
            .name("compare".into())
            .spawn(move || {
                let _ = tx.send((token, compute(&source, pretty)));
            });
        if spawned.is_err() {
            self.state = State::Failed(NO_WORKER.to_string());
        }
    }

    /// Takes the worker's answer if it came (without blocking); `true`
    /// while it is still comparing.
    pub fn poll(&mut self) -> bool {
        loop {
            match self.rx.try_recv() {
                Ok((token, answer)) if token == self.token => {
                    self.state = match answer {
                        Ok(r) => State::Ready(Box::new(r)),
                        Err(why) => State::Failed(why),
                    };
                }
                Ok(_) => {}
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        matches!(self.state, State::Comparing)
    }

    /// Waits for the answer (tests).
    #[cfg(test)]
    pub fn wait(&mut self) {
        let start = std::time::Instant::now();
        while self.poll() {
            assert!(start.elapsed() < std::time::Duration::from_secs(10));
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    /// Pretty JSON on or off: compares again.
    pub fn set_pretty(&mut self, on: bool) {
        if self.pretty != on {
            self.pretty = on;
            self.start();
        }
    }

    /// The changes found (0 while comparing or too different).
    pub fn changes(&self) -> usize {
        match &self.state {
            State::Ready(r) => match &r.shape {
                Shape::Lines { changes, .. } => changes.len(),
                Shape::TooDifferent { .. } => 0,
            },
            _ => 0,
        }
    }

    /// The change shown, by number from 0.
    #[cfg(test)]
    pub fn at(&self) -> Option<usize> {
        self.at
    }

    /// Shows the next change; `false` at the last.
    pub fn next(&mut self) -> bool {
        let to = self.at.map_or(0, |i| i + 1);
        self.go(to)
    }

    /// Shows the change before; `false` at the first.
    pub fn prev(&mut self) -> bool {
        match self.at {
            Some(i) if i > 0 => self.go(i - 1),
            _ => false,
        }
    }

    /// Shows change `i` (scrolled to at the next draw), if there is one.
    fn go(&mut self, i: usize) -> bool {
        if i >= self.changes() {
            return false;
        }
        self.at = Some(i);
        self.jump = true;
        true
    }

    /// The layout last drawn.
    #[cfg(test)]
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// The view: Back, ◀ ▶ and where, Pretty JSON, the two titles, then
    /// the lines.
    pub fn ui(&mut self, ui: &mut Ui) -> Option<CompareAction> {
        if self.poll() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(50));
        }
        let p = theme::palette_of(ui);
        let mut action = None;
        let mut step = 0i8;
        let mut pretty = self.pretty;
        let (changes, at) = (self.changes(), self.at);
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Back")
                .on_hover_text("Close the comparison")
                .clicked()
            {
                action = Some(CompareAction::Back);
            }
            if ui
                .add_enabled(at.is_some_and(|i| i > 0), Button::new("◀"))
                .on_hover_text("The change before")
                .clicked()
            {
                step = -1;
            }
            if ui
                .add_enabled(
                    changes > 0 && at.is_none_or(|i| i + 1 < changes),
                    Button::new("▶"),
                )
                .on_hover_text("The next change")
                .clicked()
            {
                step = 1;
            }
            let place = match (&self.state, at) {
                (State::Ready(_), _) if changes == 0 => String::new(),
                (State::Ready(_), Some(i)) => format!("Change {} of {changes}", i + 1),
                (State::Ready(_), None) => match changes {
                    1 => "1 change".to_string(),
                    n => format!("{n} changes"),
                },
                _ => String::new(),
            };
            if !place.is_empty() {
                ui.label(place);
            }
            ui.checkbox(&mut pretty, "Pretty JSON")
                .on_hover_text("Indent JSON bodies before comparing");
        });
        match step {
            -1 => {
                self.prev();
            }
            1 => {
                self.next();
            }
            _ => {}
        }
        self.set_pretty(pretty);
        for (marker, title, color) in [
            ("− First", &self.titles[0], p.bad_text),
            ("+ Second", &self.titles[1], p.ok_text),
        ] {
            ui.horizontal(|ui| {
                ui.label(RichText::new(marker).monospace().color(color));
                ui.add(Label::new(title.as_str()).truncate());
            });
        }
        ui.add_space(2.0);
        let width = ui.available_width();
        self.layout = layout_for(width);
        match &self.state {
            State::Comparing => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, COMPARING);
                });
            }
            State::Failed(why) => {
                ui.add(Label::new(RichText::new(why.as_str()).color(p.bad_text)).wrap());
            }
            State::Ready(r) => match &r.shape {
                Shape::TooDifferent { a_lines, b_lines } => {
                    ui.add(Label::new(RichText::new(TOO_DIFFERENT).strong()).wrap());
                    muted(ui, too_different_why(*a_lines, *b_lines));
                }
                Shape::Lines {
                    unified,
                    side,
                    changes,
                } => {
                    if changes.is_empty() {
                        muted(ui, NO_DIFFERENCES);
                    }
                    let target = match (self.jump, self.at) {
                        (true, Some(i)) => changes.get(i).map(|&(u, s)| match self.layout {
                            Layout::Unified => u,
                            Layout::SideBySide => s,
                        }),
                        _ => None,
                    };
                    let rows = RowsUi {
                        a: &r.a,
                        b: &r.b,
                        palette: &p,
                    };
                    self.offset = match self.layout {
                        Layout::Unified => rows.unified(ui, unified, target),
                        Layout::SideBySide => rows.side(ui, side, target, self.offset),
                    };
                    self.jump = false;
                }
            },
        }
        action
    }
}

/// What the too-different line adds: the sizes and the limits.
fn too_different_why(a_lines: usize, b_lines: usize) -> String {
    format!(
        "The first has {a_lines} lines and the second {b_lines}; Compare handles at most {MAX_DIFF_LINES} lines a side and {MAX_DIFF_EDITS} changed lines."
    )
}

/// The marker of a line: words or symbols, never colour alone.
fn marker(op: DiffOp) -> &'static str {
    match op {
        DiffOp::Same => " ",
        DiffOp::Removed => "−",
        DiffOp::Added => "+",
    }
}

/// A line number (from 1) right-aligned, or blanks.
fn number(n: Option<usize>) -> String {
    match n {
        Some(n) => format!("{:>5}", n + 1),
        None => " ".repeat(5),
    }
}

/// The unified text of a row.
pub fn unified_text(l: &DiffLine, a: &[String], b: &[String]) -> String {
    let line = match l.op {
        DiffOp::Added => l.b.and_then(|i| b.get(i)),
        _ => l.a.and_then(|i| a.get(i)),
    };
    format!(
        "{} {} {} {}",
        number(l.a),
        number(l.b),
        marker(l.op),
        line.map_or("", String::as_str)
    )
}

/// Draws the rows of a comparison.
struct RowsUi<'a> {
    a: &'a [String],
    b: &'a [String],
    palette: &'a theme::Palette,
}

impl RowsUi<'_> {
    fn colour(&self, op: DiffOp) -> egui::Color32 {
        match op {
            DiffOp::Same => self.palette.text,
            DiffOp::Removed => self.palette.bad_text,
            DiffOp::Added => self.palette.ok_text,
        }
    }

    /// One monospace line of a list, its background tinted for a change.
    fn line(&self, ui: &mut Ui, row: f32, text: String, op: DiffOp) {
        let rich = RichText::new(text).monospace().color(self.colour(op));
        ui.allocate_ui(vec2(ui.available_width(), row), |ui| {
            if op != DiffOp::Same {
                let tint = match op {
                    DiffOp::Removed => self.palette.bad,
                    _ => self.palette.ok,
                };
                let rect = egui::Rect::from_min_size(
                    ui.max_rect().min,
                    vec2(ui.available_width().max(ui.clip_rect().width()), row),
                );
                ui.painter()
                    .rect_filled(rect, 0.0, tint.gamma_multiply(0.14));
            }
            ui.add(Label::new(rich).extend());
        });
    }

    /// The unified layout (scrolled to row `target` if given); the scroll
    /// offset after the draw.
    fn unified(&self, ui: &mut Ui, rows: &[DiffLine], target: Option<usize>) -> f32 {
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let row = ui.fonts_mut(|f| f.row_height(&font));
        let step = row + ui.spacing().item_spacing.y;
        let mut area = ScrollArea::both()
            .id_salt("compare-unified")
            .auto_shrink([false, false]);
        if let Some(t) = target {
            area = area.vertical_scroll_offset(t.saturating_sub(CONTEXT_ROWS) as f32 * step);
        }
        let out = area.show_rows(ui, row, rows.len(), |ui, range| {
            for l in rows.get(range).unwrap_or_default() {
                self.line(ui, row, unified_text(l, self.a, self.b), l.op);
            }
        });
        out.state.clamped_offset().y
    }

    /// The side by side layout: two columns scrolled together (each also
    /// sideways); the shared scroll offset after the draw.
    fn side(&self, ui: &mut Ui, rows: &[SideRow], target: Option<usize>, offset: f32) -> f32 {
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let row = ui.fonts_mut(|f| f.row_height(&font));
        let step = row + ui.spacing().item_spacing.y;
        let want = target.map_or(offset, |t| t.saturating_sub(CONTEXT_ROWS) as f32 * step);
        let gap = ui.spacing().item_spacing.x;
        let (rect, _) = ui.allocate_exact_size(ui.available_size(), egui::Sense::hover());
        let half = ((rect.width() - gap) / 2.0).max(0.0);
        let mut offsets = [want; 2];
        for (n, side_offset) in offsets.iter_mut().enumerate() {
            let column = egui::Rect::from_min_size(
                rect.min + vec2(n as f32 * (half + gap), 0.0),
                vec2(half, rect.height()),
            );
            let mut col = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(column)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            let out = ScrollArea::both()
                .id_salt(("compare-side", n))
                .auto_shrink([false, false])
                .vertical_scroll_offset(want)
                .show_rows(&mut col, row, rows.len(), |ui, range| {
                    for r in rows.get(range).unwrap_or_default() {
                        let (line, text, op) = match n {
                            0 => (r.a, self.a, DiffOp::Removed),
                            _ => (r.b, self.b, DiffOp::Added),
                        };
                        let op = if r.changed && line.is_some() {
                            op
                        } else {
                            DiffOp::Same
                        };
                        let shown = match line {
                            Some(i) => format!(
                                "{} {} {}",
                                number(Some(i)),
                                marker(op),
                                text.get(i).map_or("", String::as_str)
                            ),
                            None => String::new(),
                        };
                        self.line(ui, row, shown, op);
                    }
                });
            *side_offset = out.state.clamped_offset().y;
        }
        // The column scrolled this pass leads; the other follows next pass.
        if (offsets[0] - want).abs() > 0.5 {
            ui.ctx().request_repaint();
            offsets[0]
        } else {
            if (offsets[1] - want).abs() > 0.5 {
                ui.ctx().request_repaint();
            }
            offsets[1]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;

    fn responses(a: &str, b: &str) -> CompareSource {
        let copy = |body: &str| {
            Arc::new(ResponseCopy {
                head: "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n".into(),
                body: body.as_bytes().to_vec(),
                dropped: false,
            })
        };
        CompareSource::Responses {
            a: copy(a),
            b: copy(b),
        }
    }

    fn view(a: &str, b: &str) -> CompareView {
        let mut v = CompareView::new(["Send 1".into(), "Send 2".into()], responses(a, b));
        v.wait();
        v
    }

    /// One pass of the view `width` points wide; the texts drawn.
    fn pass(ctx: &egui::Context, v: &mut CompareView, width: f32) -> Vec<String> {
        let input = table::testing::input((width, 700.0), vec![]);
        let mut output = ctx.run_ui(input, |ui| {
            v.ui(ui);
        });
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn narrow_panel_uses_unified_view() {
        assert_eq!(layout_for(SIDE_BY_SIDE_FROM - 1.0), Layout::Unified);
        assert_eq!(layout_for(SIDE_BY_SIDE_FROM), Layout::SideBySide);
        assert_eq!(layout_for(1200.0), Layout::SideBySide);
        let mut v = view("a\nb\nc", "a\nB\nc");
        let ctx = egui::Context::default();
        let narrow = pass(&ctx, &mut v, 500.0);
        assert_eq!(v.layout(), Layout::Unified);
        // One column: each changed line with its marker and both numbers.
        assert!(
            narrow.contains(&"    5       − b".to_string()),
            "{narrow:?}"
        );
        assert!(
            narrow.contains(&"          5 + B".to_string()),
            "{narrow:?}"
        );
        let wide = pass(&ctx, &mut v, 1000.0);
        assert_eq!(v.layout(), Layout::SideBySide);
        // Two columns: the removed line left, the added one right.
        assert!(wide.contains(&"    5 − b".to_string()), "{wide:?}");
        assert!(wide.contains(&"    5 + B".to_string()), "{wide:?}");
        assert!(wide.iter().any(|t| t == "− First"), "{wide:?}");
    }

    #[test]
    fn arrows_walk_changes() {
        let mut v = view("a\nb\nc\nd\ne\nf\ng", "a\nB\nc\nd\nE\nf\ng\nh");
        assert_eq!(v.changes(), 3);
        assert_eq!(v.at(), None);
        assert!(!v.prev(), "nothing before the first");
        assert!(v.next());
        assert_eq!(v.at(), Some(0));
        assert!(v.next());
        assert!(v.next());
        assert_eq!(v.at(), Some(2));
        assert!(!v.next(), "the last change");
        assert_eq!(v.at(), Some(2));
        assert!(v.prev());
        assert_eq!(v.at(), Some(1));
        let ctx = egui::Context::default();
        let texts = pass(&ctx, &mut v, 900.0);
        assert!(texts.contains(&"Change 2 of 3".to_string()), "{texts:?}");
        // Pretty JSON off compares again; the place starts over.
        v.set_pretty(false);
        v.wait();
        assert_eq!(v.at(), None);
        assert_eq!(v.changes(), 3);
        // No changes: the arrows have nowhere to go.
        let mut same = view("x\ny", "x\ny");
        assert_eq!(same.changes(), 0);
        assert!(!same.next());
        let texts = pass(&ctx, &mut same, 900.0);
        assert!(texts.contains(&NO_DIFFERENCES.to_string()), "{texts:?}");
    }

    #[test]
    fn stale_answers_are_ignored_and_too_different_says_so() {
        let mut v = CompareView::new(["a".into(), "b".into()], responses("x", "y"));
        // Asked again before the first answer was taken: only the second
        // counts (its token).
        v.set_pretty(false);
        v.wait();
        assert_eq!(v.token, 2);
        assert_eq!(v.changes(), 1);
        let a: String = (0..3000).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..3000).map(|i| format!("b{i}\n")).collect();
        let mut far = view(&a, &b);
        let ctx = egui::Context::default();
        let texts = pass(&ctx, &mut far, 900.0);
        assert!(texts.contains(&TOO_DIFFERENT.to_string()), "{texts:?}");
    }

    #[test]
    fn a_body_no_longer_kept_says_so() {
        let copy = ResponseCopy {
            head: "HTTP/1.1 200 OK\r\n".into(),
            body: Vec::new(),
            dropped: true,
        };
        assert!(
            response_copy_text(&copy, true).ends_with(&format!("\n{BODY_NOT_KEPT}\n")),
            "a marker, not an empty body"
        );
    }

    #[test]
    fn side_rows_pair_removed_with_added() {
        let Diff::Lines(lines) = line_diff("a\nb\nc\nd", "a\nB\nC\nX\nd") else {
            panic!()
        };
        let (side, changes) = side_rows(&lines);
        assert_eq!(changes, vec![(1, 1)]);
        assert_eq!(side.len(), 5);
        assert_eq!(
            side[1],
            SideRow {
                a: Some(1),
                b: Some(1),
                changed: true
            }
        );
        assert_eq!(
            side[3],
            SideRow {
                a: None,
                b: Some(3),
                changed: true
            }
        );
    }
}
