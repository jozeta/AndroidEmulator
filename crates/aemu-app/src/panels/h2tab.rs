//! The inspector's HTTP/2 tab (Decision 21), drawn: the pseudo-headers,
//! the trailers and a gRPC status chip in a label/value layout, then the
//! connection's streams as a clickable timeline, then what the proxy can't
//! show. The view model is built from the flow and the table's rows (by the
//! inspector's cache, at most once a second); every device or network
//! string in it is made plain and cut before it is kept.

use super::inspector::{FRAME_NOTE, MAX_STREAM_LINES, h2_lines};
use crate::theme::{self, Palette};
use crate::widgets::truncate;
use aemu_core::{
    FlowDetail, FlowId, FlowSummary, MAX_STREAMS, connection_streams, grpc_status,
    peak_concurrency, pseudo_headers, sanitize_line,
};
use egui::{Rect, RichText, Sense, Stroke, Ui, pos2, vec2};
use std::sync::Arc;

/// Characters kept of a pseudo-header or trailer value, a path or method.
const CELL_CHARS: usize = 300;
/// Trailers kept.
const MAX_TRAILERS: usize = 50;
/// A bar is never narrower than this, so very short streams stay visible.
pub const MIN_BAR: f32 = 3.0;

/// What the tab says with one stream (or none) on the connection.
pub const ONLY_THIS: &str = "Only this request on this connection";
/// What the tab says with no pseudo-headers.
pub const NO_PSEUDO: &str = "No pseudo-headers recorded";
/// The label next to this flow's bar.
pub const THIS_REQUEST: &str = "This request";
/// The duration of a stream with no end yet.
pub const WAITING: &str = "waiting";
/// The button that copies the tab as text.
pub const COPY_AS_TEXT: &str = "Copy as text";

/// How a gRPC status reads: fine, worth a look, or failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcKind {
    Ok,
    Warn,
    Bad,
}

/// The kind of gRPC status `code`: 0 is fine, 1 (cancelled) and 4
/// (deadline exceeded) are worth a look, any other code failed.
pub fn grpc_kind(code: u32) -> GrpcKind {
    match code {
        0 => GrpcKind::Ok,
        1 | 4 => GrpcKind::Warn,
        _ => GrpcKind::Bad,
    }
}

/// The name of a gRPC status code, in sentence case.
pub fn grpc_label(code: u32) -> &'static str {
    match code {
        0 => "OK",
        1 => "Cancelled",
        2 => "Unknown",
        3 => "Invalid argument",
        4 => "Deadline exceeded",
        5 => "Not found",
        6 => "Already exists",
        7 => "Permission denied",
        8 => "Resource exhausted",
        9 => "Failed precondition",
        10 => "Aborted",
        11 => "Out of range",
        12 => "Unimplemented",
        13 => "Internal",
        14 => "Unavailable",
        15 => "Data loss",
        16 => "Unauthenticated",
        _ => "Not a standard code",
    }
}

/// The gRPC status of the flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grpc {
    pub code: u32,
    /// `grpc-message`, decoded, plain and cut.
    pub message: String,
    pub kind: GrpcKind,
}

impl Grpc {
    /// The chip's words: "OK (0)", "Not found (5)".
    pub fn chip_text(&self) -> String {
        format!("{} ({})", grpc_label(self.code), self.code)
    }
}

/// One stream of the connection, placed on its time span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    pub id: FlowId,
    pub status: Option<u16>,
    pub method: String,
    pub path: String,
    /// Start, in milliseconds after the connection's first stream started.
    pub at_ms: u64,
    /// `None` while the stream has no end yet.
    pub duration_ms: Option<u64>,
    /// The flow the inspector shows.
    pub this: bool,
}

impl Stream {
    /// An error status (400 or more).
    pub fn bad(&self) -> bool {
        self.status.is_some_and(|s| s >= 400)
    }

    pub fn pending(&self) -> bool {
        self.duration_ms.is_none()
    }

    /// The status column: the code, or "…" with none yet.
    pub fn status_text(&self) -> String {
        self.status
            .map(|c| c.to_string())
            .unwrap_or_else(|| "…".into())
    }
}

/// What the HTTP/2 tab draws, built from a flow and the table's rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2View {
    /// `(name, value)`, plain and cut.
    pub pseudo: Vec<(String, String)>,
    /// `(name, value)`, plain and cut, at most [`MAX_TRAILERS`].
    pub trailers: Vec<(String, String)>,
    pub grpc: Option<Grpc>,
    /// The connection's streams, oldest first, at most [`MAX_STREAM_LINES`].
    pub streams: Vec<Stream>,
    /// Streams found on the connection (at most `MAX_STREAMS`).
    pub total: usize,
    /// The most streams open at once.
    pub peak: usize,
    /// The connection's time span in milliseconds (at least 1).
    pub span_ms: u64,
    /// The list was cut at `MAX_STREAMS`.
    pub cut: bool,
    /// The tab as text ([`h2_lines`]), for "Copy as text".
    pub text: String,
}

/// What a click in the tab asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2Action {
    /// Show this flow (a stream row was chosen).
    Select(FlowId),
    /// Copy the tab as text.
    Copy,
}

impl H2View {
    pub fn build(d: &FlowDetail, rows: &[FlowSummary]) -> H2View {
        let cell = |t: &str| sanitize_line(&truncate(t, CELL_CHARS), false);
        let pseudo = pseudo_headers(&d.summary, d)
            .iter()
            .map(|(k, v)| (cell(k), cell(v)))
            .collect();
        let trailers = d
            .trailers
            .iter()
            .take(MAX_TRAILERS)
            .map(|t| (cell(&t.name), cell(&String::from_utf8_lossy(&t.value))))
            .collect();
        let grpc = grpc_status(&d.trailers).map(|(code, message)| Grpc {
            code,
            message: cell(&message),
            kind: grpc_kind(code),
        });
        let all = connection_streams(rows, &d.summary);
        let first = all.iter().map(|s| s.start_ms).min().unwrap_or(0);
        let last = all
            .iter()
            .map(|s| {
                s.start_ms
                    .saturating_add(i64::try_from(s.duration_ms.unwrap_or(0)).unwrap_or(0))
            })
            .max()
            .unwrap_or(first);
        let span_ms = u64::try_from(last.saturating_sub(first))
            .unwrap_or(0)
            .max(1);
        let streams = all
            .iter()
            .take(MAX_STREAM_LINES)
            .map(|s| Stream {
                id: s.id,
                status: s.status,
                method: cell(&s.method),
                path: cell(&s.path),
                at_ms: u64::try_from(s.start_ms.saturating_sub(first)).unwrap_or(0),
                duration_ms: s.duration_ms,
                this: s.id == d.summary.id,
            })
            .collect();
        H2View {
            pseudo,
            trailers,
            grpc,
            streams,
            total: all.len(),
            peak: peak_concurrency(&all),
            span_ms,
            cut: all.len() >= MAX_STREAMS,
            text: h2_lines(d, rows).join("\n"),
        }
    }

    /// The summary line above the timeline.
    pub fn summary(&self) -> String {
        if self.total <= 1 {
            return ONLY_THIS.to_string();
        }
        let cut = if self.cut {
            format!(", the first {MAX_STREAM_LINES} shown")
        } else {
            String::new()
        };
        format!(
            "Same connection: {} streams, up to {} at once{cut}",
            self.total, self.peak
        )
    }

    /// Whether the timeline has a time axis (more than one stream).
    pub fn has_axis(&self) -> bool {
        self.total > 1
    }
}

/// A time on an axis spanning `span_ms`: milliseconds, or seconds with one
/// decimal when the span is over 10 s.
pub fn format_ms(ms: u64, span_ms: u64) -> String {
    if span_ms > 10_000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

/// The left and right edge of a stream's bar between `left` and `right`:
/// placed on the connection's span, at least [`MIN_BAR`] wide (or the
/// whole track when that is narrower), running to `right` while the stream
/// has no end, and never outside the track.
pub fn bar_x(s: &Stream, span_ms: u64, left: f32, right: f32) -> (f32, f32) {
    let right = right.max(left);
    let width = right - left;
    let min = MIN_BAR.min(width);
    let span = span_ms.max(1) as f64;
    let at = |ms: u64| left + ((ms as f64 / span).clamp(0.0, 1.0) as f32) * width;
    let x0 = at(s.at_ms).min(right - min);
    let x1 = match s.duration_ms {
        Some(d) => at(s.at_ms.saturating_add(d)),
        None => right,
    };
    (x0, x1.max(x0 + min).min(right))
}

/// Width of the muted label column of the top section.
const LABEL_W: f32 = 76.0;
/// Below this panel width the top section's labels go above their values.
const STACK_LABELS_BELOW: f32 = 320.0;
/// Height of one stream row, side by side and stacked.
const ROW_H: f32 = 24.0;
const ROW_H_STACKED: f32 = 40.0;
/// Height of the time axis under the rows.
const AXIS_H: f32 = 26.0;
/// The timeline's columns: the mark gutter, status, method, duration.
const GUTTER_W: f32 = 18.0;
const STATUS_W: f32 = 40.0;
const METHOD_W: f32 = 64.0;
const DURATION_W: f32 = 84.0;
/// Space between the path and the bar track.
const TRACK_GAP: f32 = 12.0;
/// The bar track is never narrower than this beside the text.
pub const MIN_TRACK: f32 = 80.0;
/// The narrowest path column before the rows stack.
const MIN_PATH: f32 = 40.0;
/// Below this panel width the rows always stack.
pub const STACK_BELOW: f32 = 240.0;
/// Space kept between two axis labels.
const LABEL_GAP: f32 = 8.0;

/// Where a timeline row's parts go in a panel `width` wide from `left`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Columns {
    /// Text on one line and the bar under it (a narrow panel).
    pub stacked: bool,
    pub row_h: f32,
    pub status_x: f32,
    pub method_x: f32,
    pub method_w: f32,
    pub path_x: f32,
    pub path_w: f32,
    pub bar_left: f32,
    pub bar_right: f32,
    /// The duration column is shown (at the right edge).
    pub duration: bool,
}

/// The timeline's columns for a panel `width` wide. As it narrows, the
/// duration column goes first, then the path column shrinks (the bar track
/// keeps [`MIN_TRACK`]), and then the rows stack.
pub fn columns(left: f32, width: f32) -> Columns {
    let width = width.max(0.0);
    let right = left + width;
    let status_x = left + GUTTER_W;
    let method_x = status_x + STATUS_W;
    let path_x = method_x + METHOD_W;
    let side = |path_w: f32, duration: bool| Columns {
        stacked: false,
        row_h: ROW_H,
        status_x,
        method_x,
        method_w: METHOD_W - 6.0,
        path_x,
        path_w,
        bar_left: path_x + path_w + TRACK_GAP,
        bar_right: right - if duration { DURATION_W + 8.0 } else { 4.0 },
        duration,
    };
    if width >= STACK_BELOW {
        let path_w = (width * 0.28).clamp(90.0, 320.0);
        for duration in [true, false] {
            let c = side(path_w, duration);
            if c.bar_right - c.bar_left >= MIN_TRACK {
                return c;
            }
        }
        let path_w = right - 4.0 - MIN_TRACK - TRACK_GAP - path_x;
        if path_w >= MIN_PATH {
            return side(path_w, false);
        }
    }
    let end = (right - 4.0).max(left);
    let method_x = method_x.min(end);
    let path_x = path_x.min(end);
    Columns {
        stacked: true,
        row_h: ROW_H_STACKED,
        status_x: status_x.min(end),
        method_x,
        method_w: (METHOD_W - 6.0).min(end - method_x),
        path_x,
        path_w: end - path_x,
        bar_left: status_x.min(end),
        bar_right: end,
        duration: false,
    }
}

/// The axis labels of a track from `left` to `right` spanning `span_ms`:
/// `(text, left edge, right edge)`, measured with `width_of`. 0 always, then
/// the end and the middle only where they don't come near another label.
pub fn axis_labels(
    left: f32,
    right: f32,
    span_ms: u64,
    width_of: impl Fn(&str) -> f32,
) -> Vec<(String, f32, f32)> {
    let label = |ms: u64| format_ms(ms, span_ms);
    let first = label(0);
    let w = width_of(&first);
    let first = (first, left, left + w);
    let end = label(span_ms);
    let w = width_of(&end);
    let end = (end, right - w, right);
    let end = (end.1 >= first.2 + LABEL_GAP).then_some(end);
    let mid = label(span_ms / 2);
    let w = width_of(&mid);
    let c = (left + right) / 2.0;
    let mid = (mid, c - w / 2.0, c + w / 2.0);
    let mid_fits =
        mid.1 >= first.2 + LABEL_GAP && end.as_ref().is_some_and(|e| mid.2 + LABEL_GAP <= e.1);
    let mut out = vec![first];
    if mid_fits {
        out.push(mid);
    }
    out.extend(end);
    out
}

/// Draws the tab; what a click asked for.
pub fn ui(ui: &mut Ui, view: &H2View, p: &Palette) -> Option<H2Action> {
    let mut action = None;
    top_section(ui, view, p);
    ui.add_space(4.0);
    ui.separator();
    // The button keeps its place on the right; the summary wraps beside it.
    let width = ui.available_width();
    ui.allocate_ui_with_layout(
        vec2(width, 0.0),
        egui::Layout::right_to_left(egui::Align::TOP),
        |ui| {
            if ui
                .small_button(COPY_AS_TEXT)
                .on_hover_text("Copy this tab as plain text")
                .clicked()
            {
                action = Some(H2Action::Copy);
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::TOP), |ui| {
                ui.add(egui::Label::new(RichText::new(view.summary()).strong()).wrap());
            });
        },
    );
    if let Some(id) = timeline(ui, view, p) {
        action = Some(H2Action::Select(id));
    }
    ui.add_space(4.0);
    ui.separator();
    ui.horizontal_top(|ui| {
        info_mark(ui, p);
        ui.add(egui::Label::new(RichText::new(FRAME_NOTE).color(p.muted)).wrap());
    });
    action
}

/// One row of the top section: a muted label, then `add` on the right.
/// In a panel narrower than [`STACK_LABELS_BELOW`] the label goes above.
fn labelled(ui: &mut Ui, label: &str, p: &Palette, add: impl FnOnce(&mut Ui)) {
    if ui.available_width() < STACK_LABELS_BELOW {
        ui.label(RichText::new(label).color(p.muted));
        ui.vertical(add);
        return;
    }
    ui.horizontal_top(|ui| {
        let font = egui::TextStyle::Body.resolve(ui.style());
        let (rect, _) = ui.allocate_exact_size(
            vec2(LABEL_W, ui.fonts_mut(|f| f.row_height(&font))),
            Sense::hover(),
        );
        ui.painter().text(
            rect.left_top(),
            egui::Align2::LEFT_TOP,
            label,
            font,
            p.muted,
        );
        ui.vertical(add);
    });
}

/// A name (muted) and its value (normal text), both monospace.
fn pair(ui: &mut Ui, name: &str, value: &str, p: &Palette) {
    ui.label(RichText::new(name).monospace().color(p.muted));
    ui.add(egui::Label::new(RichText::new(value).monospace().color(p.text)).wrap());
}

fn top_section(ui: &mut Ui, view: &H2View, p: &Palette) {
    labelled(ui, "Request", p, |ui| {
        if view.pseudo.is_empty() {
            ui.label(RichText::new(NO_PSEUDO).color(p.muted));
            return;
        }
        ui.horizontal_wrapped(|ui| {
            for (name, value) in &view.pseudo {
                ui.spacing_mut().item_spacing.x = 6.0;
                pair(ui, name, value, p);
                ui.add_space(10.0);
            }
        });
    });
    if let Some(g) = &view.grpc {
        labelled(ui, "gRPC", p, |ui| {
            ui.horizontal_wrapped(|ui| {
                grpc_chip(ui, g, p);
                if !g.message.is_empty() {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("\u{201c}{}\u{201d}", g.message)).color(p.text),
                        )
                        .wrap(),
                    );
                }
            });
        });
    }
    labelled(ui, "Trailers", p, |ui| {
        if view.trailers.is_empty() {
            ui.label(RichText::new("No trailers").color(p.muted));
        }
        for (name, value) in &view.trailers {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                pair(ui, name, value, p);
            });
        }
    });
}

/// The tone (fill, outline, dot) and text colour of a gRPC `kind`.
fn kind_colors(kind: GrpcKind, p: &Palette) -> (egui::Color32, egui::Color32) {
    match kind {
        GrpcKind::Ok => (p.ok, p.ok_text),
        GrpcKind::Warn => (p.warn, p.warn_text),
        GrpcKind::Bad => (p.bad, p.bad_text),
    }
}

/// A rounded chip with a dot, the status name and its code.
fn grpc_chip(ui: &mut Ui, g: &Grpc, p: &Palette) {
    let (tone, text) = kind_colors(g.kind, p);
    egui::Frame::new()
        .fill(tone.gamma_multiply(0.14))
        .stroke(Stroke::new(1.0, tone.gamma_multiply(0.6)))
        .corner_radius(theme::control_radius())
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
                ui.painter().circle_filled(dot.center(), 4.0, tone);
                ui.label(RichText::new(g.chip_text()).color(text).strong());
            });
        })
        .response
        .on_hover_text(format!("gRPC status code {}", g.code));
}

/// A small painted "i" in a circle (no font glyph needed).
fn info_mark(ui: &mut Ui, p: &Palette) {
    let size = ui.text_style_height(&egui::TextStyle::Body);
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let c = rect.center();
    let r = size * 0.42;
    let painter = ui.painter();
    painter.circle_stroke(c, r, Stroke::new(1.2, p.muted));
    painter.circle_filled(pos2(c.x, c.y - r * 0.48), 1.1, p.muted);
    painter.line_segment(
        [pos2(c.x, c.y - r * 0.12), pos2(c.x, c.y + r * 0.55)],
        Stroke::new(1.4, p.muted),
    );
}

/// Lays out `text` on one line, cut with "…" at `max` points.
fn one_line(
    ui: &Ui,
    text: &str,
    font: &egui::FontId,
    color: egui::Color32,
    max: f32,
) -> Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::single_section(
        text.to_string(),
        egui::TextFormat::simple(font.clone(), color),
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(max);
    ui.fonts_mut(|f| f.layout_job(job))
}

/// Paints `text` at `x`, centred on `mid`, cut at `max` points.
fn text_at(
    ui: &Ui,
    x: f32,
    mid: f32,
    text: &str,
    font: &egui::FontId,
    color: egui::Color32,
    max: f32,
) {
    let g = one_line(ui, text, font, color, max);
    let y = mid - g.size().y / 2.0;
    ui.painter().galley(pos2(x, y), g, color);
}

/// The connection's streams as rows with bars on its time span, then the
/// time axis. A row (clicked, or Enter/Space with focus) asks for its flow.
fn timeline(ui: &mut Ui, view: &H2View, p: &Palette) -> Option<FlowId> {
    if view.streams.is_empty() {
        return None;
    }
    let width = ui.available_width().max(0.0);
    let left = ui.cursor().left();
    let c = columns(left, width);
    let rows_h = c.row_h * view.streams.len() as f32;
    let height = rows_h + if view.has_axis() { AXIS_H } else { 2.0 };
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let mono = egui::TextStyle::Monospace.resolve(ui.style());
    let small = egui::TextStyle::Small.resolve(ui.style());
    let hover = p.elevated.lerp_to_gamma(p.accent, 0.14);
    let mut chosen = None;
    for (i, s) in view.streams.iter().enumerate() {
        let row = Rect::from_min_size(
            pos2(rect.left(), rect.top() + c.row_h * i as f32),
            vec2(width, c.row_h),
        );
        // Keyed by the flow, so focus stays on the same stream across rebuilds.
        let response = ui.interact(row, ui.scope_id().with(("h2-stream", s.id)), Sense::click());
        response.widget_info(|| {
            let this = if s.this { "This request: " } else { "" };
            egui::WidgetInfo::labeled(
                egui::Role::Button,
                true,
                format!("{this}{} {} {}", s.status_text(), s.method, s.path),
            )
        });
        if response.gained_focus() {
            response.scroll_to_me(None);
        }
        if response.clicked() {
            // Keyboard use goes on from the row chosen.
            response.request_focus();
            chosen = Some(s.id);
        }
        if !ui.is_rect_visible(row) {
            continue;
        }
        let time = match s.duration_ms {
            Some(ms) => format_ms(ms, view.span_ms),
            None => WAITING.to_string(),
        };
        let tip = if s.this {
            format!("{THIS_REQUEST} ({time})")
        } else {
            format!("Show this request ({time})")
        };
        let response = response.on_hover_text(tip);
        let (text_mid, bar_mid) = if c.stacked {
            (row.top() + 12.0, row.top() + 30.0)
        } else {
            (row.center().y, row.center().y)
        };
        let painter = ui.painter();
        if s.this {
            painter.rect_filled(row, theme::control_radius(), p.accent.gamma_multiply(0.10));
        } else if response.hovered() {
            painter.rect_filled(row, theme::control_radius(), hover);
        }
        if response.has_focus() {
            painter.rect_stroke(
                row.shrink(1.0),
                theme::control_radius(),
                Stroke::new(1.5, p.accent),
                egui::StrokeKind::Inside,
            );
        }
        if s.this {
            // The gutter's mark, painted (no font glyph needed).
            let (x, m) = (rect.left() + 5.0, text_mid);
            painter.add(egui::Shape::convex_polygon(
                vec![pos2(x, m - 5.0), pos2(x + 8.0, m), pos2(x, m + 5.0)],
                p.accent,
                Stroke::NONE,
            ));
        }
        let status_color = if s.bad() { p.bad_text } else { p.text };
        let status_w = (STATUS_W - 4.0).min(c.method_x - c.status_x);
        let status = s.status_text();
        text_at(
            ui,
            c.status_x,
            text_mid,
            &status,
            &mono,
            status_color,
            status_w,
        );
        text_at(
            ui, c.method_x, text_mid, &s.method, &mono, p.text, c.method_w,
        );
        text_at(ui, c.path_x, text_mid, &s.path, &mono, p.text, c.path_w);
        let (x0, x1) = bar_x(s, view.span_ms, c.bar_left, c.bar_right);
        let tone = if s.this {
            p.accent
        } else if s.bad() {
            p.bad
        } else {
            p.muted.gamma_multiply(0.75)
        };
        let painter = ui.painter();
        let m = bar_mid;
        if s.pending() {
            // Open-ended: an outlined, lighter bar to the right edge, an
            // arrowhead at its end.
            let tip = (x1 - 7.0).max(x0);
            let body = Rect::from_min_max(pos2(x0, m - 4.0), pos2(tip, m + 4.0));
            painter.rect_filled(body, 2.0, tone.gamma_multiply(0.45));
            painter.rect_stroke(body, 2.0, Stroke::new(1.0, tone), egui::StrokeKind::Inside);
            painter.add(egui::Shape::convex_polygon(
                vec![pos2(tip, m - 6.0), pos2(x1, m), pos2(tip, m + 6.0)],
                tone,
                Stroke::NONE,
            ));
        } else {
            let bar = Rect::from_min_max(pos2(x0, m - 5.0), pos2(x1, m + 5.0));
            painter.rect_filled(bar, 3.0, tone);
        }
        if s.this {
            // Beside the bar where there is room, else as a tag on it (the
            // row's tooltip and accessible label say it too).
            let size = one_line(ui, THIS_REQUEST, &small, p.accent, 140.0).size();
            let (w, y) = (size.x, m - size.y / 2.0);
            if x1 + 6.0 + w <= c.bar_right {
                text_at(ui, x1 + 6.0, m, THIS_REQUEST, &small, p.accent, 140.0);
            } else if x0 - 6.0 - w >= c.bar_left {
                text_at(ui, x0 - 6.0 - w, m, THIS_REQUEST, &small, p.accent, 140.0);
            } else if x1 - x0 >= w + 16.0 {
                let tag = Rect::from_min_size(pos2(x0 + 4.0, y - 1.0), vec2(w + 8.0, size.y + 2.0));
                ui.painter().rect_filled(tag, 3.0, p.accent);
                text_at(ui, x0 + 8.0, m, THIS_REQUEST, &small, p.on_accent, 140.0);
            }
        }
        if c.duration {
            let color = if s.pending() { p.muted } else { p.text };
            let g = one_line(ui, &time, &mono, color, DURATION_W);
            let y = text_mid - g.size().y / 2.0;
            ui.painter()
                .galley(pos2(rect.right() - g.size().x - 4.0, y), g, color);
        }
    }
    if view.has_axis() {
        let top = rect.top() + rows_h + 3.0;
        let line = Stroke::new(1.0, p.border);
        ui.painter()
            .line_segment([pos2(c.bar_left, top), pos2(c.bar_right, top)], line);
        let labels = axis_labels(c.bar_left, c.bar_right, view.span_ms, |t| {
            one_line(ui, t, &small, p.muted, f32::INFINITY).size().x
        });
        for x in [c.bar_left, c.bar_right] {
            ui.painter()
                .line_segment([pos2(x, top), pos2(x, top + 4.0)], line);
        }
        for (i, (text, x0, x1)) in labels.into_iter().enumerate() {
            if i > 0 && x1 < c.bar_right {
                // The middle tick.
                let x = (x0 + x1) / 2.0;
                ui.painter()
                    .line_segment([pos2(x, top), pos2(x, top + 4.0)], line);
            }
            text_at(ui, x0, top + 12.0, &text, &small, p.muted, f32::INFINITY);
        }
    }
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use aemu_core::{
        FlowState, FlowStore, Header, NewFlow, OffsetDateTime, Protocol, StoreLimits, Transport,
    };
    use std::sync::Arc;

    fn h(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    fn store(dir: &tempfile::TempDir) -> Arc<FlowStore> {
        Arc::new(FlowStore::new(
            dir.path().join("spill"),
            StoreLimits::default(),
        ))
    }

    /// An HTTP/2 flow on connection 1 started `at_ms` after a fixed time.
    fn begin_h2(s: &FlowStore, method: &str, path: &str, at_ms: i64) -> FlowId {
        s.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time")
                    + time_ms(at_ms),
                device: "d".into(),
                conn: 1,
                method: method.into(),
                scheme: "https".into(),
                host: "api.example.com".into(),
                path: path.into(),
                protocol: Some(Protocol::Http2),
                transport: Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        )
    }

    fn time_ms(ms: i64) -> std::time::Duration {
        std::time::Duration::from_millis(u64::try_from(ms).expect("ms"))
    }

    fn rows(s: &FlowStore, ids: &[FlowId]) -> Vec<FlowSummary> {
        ids.iter()
            .map(|&id| s.detail(id).expect("flow").summary)
            .collect()
    }

    fn stream(id: u64, at: u64, dur: Option<u64>) -> Stream {
        Stream {
            id: FlowId(id),
            status: Some(200),
            method: "GET".into(),
            path: "/x".into(),
            at_ms: at,
            duration_ms: dur,
            this: false,
        }
    }

    /// Texts drawn in one pass of [`ui`], and what was clicked.
    fn pass(
        ctx: &egui::Context,
        view: &H2View,
        events: Vec<egui::Event>,
    ) -> (Option<H2Action>, Vec<(String, egui::Rect)>) {
        pass_sized(ctx, view, events, (1000.0, 800.0))
    }

    fn pass_sized(
        ctx: &egui::Context,
        view: &H2View,
        events: Vec<egui::Event>,
        size: (f32, f32),
    ) -> (Option<H2Action>, Vec<(String, egui::Rect)>) {
        let mut action = None;
        let input = table::testing::input(size, events);
        let mut output = ctx.run_ui(input, |ui| {
            let p = theme::palette_of(ui);
            action = super::ui(ui, view, &p);
        });
        output.textures_delta.clear();
        let mut texts = vec![];
        fn walk(shape: &egui::Shape, texts: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(t) => {
                    texts.push((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                _ => {}
            }
        }
        for c in &output.shapes {
            walk(&c.shape, &mut texts);
        }
        (action, texts)
    }

    fn click(ctx: &egui::Context, view: &H2View, label: &str) -> Option<H2Action> {
        pass(ctx, view, vec![]);
        let (_, texts) = pass(ctx, view, vec![]);
        let at = texts
            .iter()
            .rev()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let a = pass(ctx, view, down).0;
        a.or(pass(ctx, view, up).0)
    }

    fn texts(view: &H2View) -> Vec<String> {
        let ctx = egui::Context::default();
        pass(&ctx, view, vec![]);
        pass(&ctx, view, vec![])
            .1
            .into_iter()
            .map(|(t, _)| t)
            .collect()
    }

    #[test]
    fn h2_view_model_from_flow() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "GET", "/v1/items", 0);
        s.respond(a, 200, vec![]);
        s.finish(a, FlowState::Complete);
        let b = begin_h2(&s, "POST", "/v1/items.Get", 50);
        s.respond(b, 200, vec![]);
        let c = begin_h2(&s, "GET", "/v1/health", 80);
        s.respond(c, 503, vec![]);
        let mut d = s.detail(b).expect("flow");
        d.trailers = vec![
            h("grpc-status", "5"),
            h("grpc-message", "not%20found\u{1b}[31m"),
        ];
        let all = rows(&s, &[a, b, c]);
        let v = H2View::build(&d, &all);
        let names: Vec<&str> = v.pseudo.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [":method", ":scheme", ":authority", ":path", ":status"]
        );
        assert_eq!(v.pseudo[3].1, "/v1/items.Get");
        assert_eq!(v.trailers.len(), 2);
        assert_eq!(v.trailers[0], ("grpc-status".into(), "5".into()));
        assert!(!v.trailers[1].1.contains('\u{1b}'), "{:?}", v.trailers);
        let g = v.grpc.as_ref().expect("grpc");
        assert_eq!((g.code, g.kind), (5, GrpcKind::Bad));
        assert_eq!(g.chip_text(), "Not found (5)");
        assert!(g.message.starts_with("not found") && !g.message.contains('\u{1b}'));
        assert_eq!(v.streams.len(), 3);
        assert_eq!(v.total, 3);
        let this: Vec<FlowId> = v.streams.iter().filter(|s| s.this).map(|s| s.id).collect();
        assert_eq!(this, [b]);
        assert_eq!(v.streams[0].at_ms, 0);
        assert_eq!(v.streams[1].at_ms, 50);
        assert!(v.streams[2].bad() && !v.streams[1].bad());
        assert!(!v.cut);
        assert_eq!(v.text, h2_lines(&d, &all).join("\n"));
        assert!(v.has_axis());
        // The drawn tab: the labels, the chip's words, the stream rows.
        let drawn = texts(&v);
        for want in [
            "Request",
            "gRPC",
            "Trailers",
            ":method",
            "Not found (5)",
            "/v1/health",
            THIS_REQUEST,
            COPY_AS_TEXT,
            FRAME_NOTE,
        ] {
            assert!(drawn.iter().any(|t| t == want), "{want} in {drawn:?}");
        }
        assert!(
            drawn
                .iter()
                .any(|t| t.starts_with("Same connection: 3 streams")),
            "{drawn:?}"
        );
        // Without grpc-status there is no gRPC row.
        d.trailers.clear();
        let v = H2View::build(&d, &all);
        assert!(v.grpc.is_none());
        let drawn = texts(&v);
        assert!(!drawn.iter().any(|t| t == "gRPC"), "{drawn:?}");
        assert!(drawn.iter().any(|t| t == "No trailers"), "{drawn:?}");
    }

    #[test]
    fn grpc_chip_kind_by_code() {
        assert_eq!(grpc_kind(0), GrpcKind::Ok);
        assert_eq!(grpc_kind(1), GrpcKind::Warn);
        assert_eq!(grpc_kind(4), GrpcKind::Warn);
        for code in [2, 3, 5, 13, 14, 16, 99] {
            assert_eq!(grpc_kind(code), GrpcKind::Bad, "{code}");
        }
        // The meaning is in the words too, never in the colour alone.
        assert_eq!(grpc_label(0), "OK");
        assert_eq!(grpc_label(1), "Cancelled");
        assert_eq!(grpc_label(4), "Deadline exceeded");
        assert_eq!(grpc_label(99), "Not a standard code");
    }

    #[test]
    fn pending_stream_is_open_ended() {
        let open = stream(1, 100, None);
        assert!(open.pending());
        let (x0, x1) = bar_x(&open, 400, 0.0, 400.0);
        assert_eq!((x0, x1), (100.0, 400.0));
        // A finished one ends where it ended, and a very short one keeps
        // the minimum width, even at the very end.
        let done = stream(2, 0, Some(200));
        assert_eq!(bar_x(&done, 400, 0.0, 400.0), (0.0, 200.0));
        let blip = stream(3, 400, Some(0));
        let (x0, x1) = bar_x(&blip, 400, 0.0, 400.0);
        assert!(x1 - x0 >= MIN_BAR && x1 <= 400.0, "{x0} {x1}");
        // Drawn: "waiting" in the duration column.
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "GET", "/a", 0);
        s.respond(a, 200, vec![]);
        s.finish(a, FlowState::Complete);
        let b = begin_h2(&s, "GET", "/stream", 10);
        let d = s.detail(a).expect("flow");
        let v = H2View::build(&d, &rows(&s, &[a, b]));
        assert!(v.streams[1].pending());
        assert_eq!(v.streams[1].status_text(), "…");
        let drawn = texts(&v);
        assert!(drawn.iter().any(|t| t == WAITING), "{drawn:?}");
    }

    #[test]
    fn single_stream_shows_only_this_request() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "GET", "/a", 0);
        let d = s.detail(a).expect("flow");
        let v = H2View::build(&d, &rows(&s, &[a]));
        assert!(!v.has_axis());
        assert_eq!(v.summary(), ONLY_THIS);
        let drawn = texts(&v);
        assert!(drawn.iter().any(|t| t == ONLY_THIS), "{drawn:?}");
        assert!(!drawn.iter().any(|t| t == "0 ms"), "no axis: {drawn:?}");
        // No pseudo-headers (not an HTTP/2 flow): said so.
        let mut d1 = d.clone();
        d1.summary.protocol = Some(Protocol::Http1);
        let v = H2View::build(&d1, &[]);
        assert!(v.pseudo.is_empty());
        assert!(texts(&v).iter().any(|t| t == NO_PSEUDO));
    }

    #[test]
    fn summary_and_axis_words() {
        let mut v = H2View {
            pseudo: vec![],
            trailers: vec![],
            grpc: None,
            streams: vec![stream(1, 0, Some(10)), stream(2, 5, None)],
            total: 12,
            peak: 4,
            span_ms: 420,
            cut: false,
            text: String::new(),
        };
        assert_eq!(v.summary(), "Same connection: 12 streams, up to 4 at once");
        v.cut = true;
        assert_eq!(
            v.summary(),
            "Same connection: 12 streams, up to 4 at once, the first 500 shown"
        );
        assert_eq!(format_ms(210, 420), "210 ms");
        assert_eq!(format_ms(10_000, 10_000), "10000 ms");
        assert_eq!(format_ms(6_300, 12_600), "6.3 s");
        let drawn = texts(&v);
        for want in ["0 ms", "210 ms", "420 ms"] {
            assert!(drawn.iter().any(|t| t == want), "{want} in {drawn:?}");
        }
    }

    #[test]
    fn a_stream_row_click_or_key_asks_to_select_its_flow() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "GET", "/first", 0);
        let b = begin_h2(&s, "GET", "/second", 20);
        let d = s.detail(a).expect("flow");
        let v = H2View::build(&d, &rows(&s, &[a, b]));
        let ctx = egui::Context::default();
        assert_eq!(click(&ctx, &v, "/second"), Some(H2Action::Select(b)));
        // The row keeps keyboard focus: Enter chooses it again.
        let key = |pressed| egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let a1 = pass(&ctx, &v, vec![key(true)]).0;
        let a2 = pass(&ctx, &v, vec![key(false)]).0;
        assert_eq!(a1.or(a2), Some(H2Action::Select(b)));
    }

    #[test]
    fn copy_as_text_uses_h2_lines() {
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "GET", "/a", 0);
        let mut d = s.detail(a).expect("flow");
        d.trailers = vec![h("grpc-status", "0")];
        let all = rows(&s, &[a]);
        let v = H2View::build(&d, &all);
        assert_eq!(v.text, h2_lines(&d, &all).join("\n"));
        let ctx = egui::Context::default();
        assert_eq!(click(&ctx, &v, COPY_AS_TEXT), Some(H2Action::Copy));
    }

    #[test]
    fn the_tab_glyphs_render_in_the_default_fonts() {
        use egui::epaint::text::{FontDefinitions, Fonts, TextOptions};
        let mut fonts = Fonts::new(TextOptions::default(), FontDefinitions::default());
        let mut view = fonts.with_pixels_per_point(1.0);
        assert!(view.has_glyphs(&egui::FontId::monospace(12.0), "…"));
        assert!(view.has_glyphs(&egui::FontId::proportional(12.0), "…"));
        assert!(view.has_glyphs(&egui::FontId::proportional(12.0), "\u{201c}\u{201d}"));
    }

    #[test]
    fn bar_x_stays_inside_its_track() {
        // Span 1 (a connection with no time), a stream past the span.
        let late = stream(1, 50, Some(10));
        let (x0, x1) = bar_x(&late, 1, 0.0, 100.0);
        assert!((0.0..=100.0).contains(&x0) && x1 <= 100.0 && x1 - x0 >= MIN_BAR);
        // A huge duration ends at the right edge.
        let huge = stream(2, 0, Some(u64::MAX));
        assert_eq!(bar_x(&huge, 400, 10.0, 90.0), (10.0, 90.0));
        let huge_late = stream(3, u64::MAX, Some(u64::MAX));
        let (x0, x1) = bar_x(&huge_late, 400, 10.0, 90.0);
        assert!(x0 >= 10.0 && x1 <= 90.0 && x1 - x0 >= MIN_BAR, "{x0} {x1}");
        // A track narrower than the minimum bar: the bar fills it, no more.
        let (x0, x1) = bar_x(&stream(4, 0, Some(1)), 400, 10.0, 12.0);
        assert_eq!((x0, x1), (10.0, 12.0));
        // An inverted track never gives an inverted bar.
        let (x0, x1) = bar_x(&stream(5, 0, None), 400, 10.0, 5.0);
        assert!(x0 <= x1, "{x0} {x1}");
        // Pending at the very end: still visible, still inside.
        let (x0, x1) = bar_x(&stream(6, 400, None), 400, 0.0, 200.0);
        assert!(x1 == 200.0 && x1 - x0 >= MIN_BAR, "{x0} {x1}");
        // Span 0 through build: a single stream with no time at all.
        let dir = tempfile::tempdir().expect("dir");
        let s = store(&dir);
        let a = begin_h2(&s, "GET", "/a", 0);
        let d = s.detail(a).expect("flow");
        assert_eq!(H2View::build(&d, &rows(&s, &[a])).span_ms, 1);
    }

    #[test]
    fn columns_give_way_as_the_panel_narrows() {
        let wide = columns(0.0, 1000.0);
        assert!(!wide.stacked && wide.duration);
        assert!(wide.bar_right - wide.bar_left >= MIN_TRACK);
        // The duration column goes first.
        let mid = columns(0.0, 300.0);
        assert!(!mid.stacked && !mid.duration, "{mid:?}");
        assert!(mid.bar_right - mid.bar_left >= MIN_TRACK, "{mid:?}");
        assert!(mid.bar_right <= 300.0);
        // Then the row stacks: text on one line, the bar under it.
        let narrow = columns(0.0, 200.0);
        assert!(narrow.stacked && !narrow.duration, "{narrow:?}");
        assert!(narrow.bar_right <= 200.0 && narrow.bar_left < narrow.bar_right);
        // Every width from tiny to wide: nothing past the right edge.
        for w in (40..1400).step_by(7) {
            let w = w as f32;
            let c = columns(0.0, w);
            assert!(c.bar_left <= c.bar_right && c.bar_right <= w, "{w} {c:?}");
            assert!(c.path_x + c.path_w <= w, "{w} {c:?}");
            assert!(
                c.stacked || c.bar_right - c.bar_left >= MIN_TRACK,
                "{w} {c:?}"
            );
        }
    }

    #[test]
    fn axis_labels_never_overlap() {
        let width = |t: &str| t.chars().count() as f32 * 7.0;
        let all = axis_labels(0.0, 600.0, 420, width);
        let names: Vec<&str> = all.iter().map(|(t, _, _)| t.as_str()).collect();
        assert_eq!(names, ["0 ms", "210 ms", "420 ms"]);
        // A narrow track gives up the middle tick, then the end one.
        let some = axis_labels(0.0, 120.0, 10_000, width);
        let names: Vec<&str> = some.iter().map(|(t, _, _)| t.as_str()).collect();
        assert_eq!(names, ["0 ms", "10000 ms"]);
        let one = axis_labels(0.0, 40.0, 10_000, width);
        assert_eq!(one.len(), 1);
        for track in [20.0, 60.0, 80.0, 100.0, 140.0, 200.0, 400.0] {
            let l = axis_labels(0.0, track, 9_999, width);
            for w in l.windows(2) {
                assert!(w[0].2 + 4.0 <= w[1].1, "{track} {l:?}");
            }
        }
    }

    /// A view of `n` streams on one connection, the second one shown.
    fn many(n: u64) -> H2View {
        let streams: Vec<Stream> = (0..n)
            .map(|i| Stream {
                this: i == 1,
                status: Some(if i % 7 == 3 { 503 } else { 200 }),
                path: format!("/v1/items/{i}/with/a/rather/long/path"),
                ..stream(i + 1, i * 13, if i % 5 == 4 { None } else { Some(40 + i) })
            })
            .collect();
        H2View {
            pseudo: vec![
                (":method".into(), "POST".into()),
                (":authority".into(), "api.example.com".into()),
                (":path".into(), "/v1/items.Get".into()),
            ],
            trailers: vec![("grpc-status".into(), "4".into())],
            grpc: Some(Grpc {
                code: 4,
                message: "slow".into(),
                kind: GrpcKind::Warn,
            }),
            total: streams.len(),
            peak: 3,
            span_ms: n * 13 + 600,
            cut: n >= 500,
            streams,
            text: String::new(),
        }
    }

    /// The texts of a settled pass at `size`, in the `light` theme or not.
    fn render(view: &H2View, size: (f32, f32), light: bool) -> Vec<(String, egui::Rect)> {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        ctx.set_theme(if light {
            egui::Theme::Light
        } else {
            egui::Theme::Dark
        });
        pass_sized(&ctx, view, vec![], size);
        pass_sized(&ctx, view, vec![], size).1
    }

    /// Nothing drawn past the right edge, and no two texts on top of each
    /// other (the axis labels among them).
    fn fits(texts: &[(String, egui::Rect)], width: f32) {
        for (t, r) in texts {
            assert!(r.right() <= width + 0.5, "{t:?} at {r:?} past {width}");
        }
        for (i, (a, ra)) in texts.iter().enumerate() {
            for (b, rb) in texts.iter().skip(i + 1) {
                let overlap = ra.shrink(1.0).intersects(rb.shrink(1.0));
                assert!(!overlap, "{a:?} {ra:?} overlaps {b:?} {rb:?}");
            }
        }
    }

    #[test]
    fn the_tab_fits_narrow_panels_in_both_themes() {
        let view = many(6);
        for width in [200.0, 300.0, 1000.0] {
            for light in [false, true] {
                let texts = render(&view, (width, 900.0), light);
                fits(&texts, width);
                let has = |s: &str| texts.iter().any(|(t, _)| t == s);
                assert!(has("0 ms"), "{width} {texts:?}");
                assert!(has(THIS_REQUEST) || width < 300.0, "{width} {texts:?}");
                assert!(has("Deadline exceeded (4)"), "{texts:?}");
                // The duration column only where there is room for it.
                assert_eq!(has(WAITING), width >= 1000.0, "{width} {texts:?}");
            }
        }
    }

    #[test]
    fn five_hundred_rows_paint_only_what_shows() {
        let view = many(500);
        assert!(view.summary().ends_with("the first 500 shown"));
        for width in [200.0, 300.0, 1000.0] {
            let texts = render(&view, (width, 800.0), true);
            fits(&texts, width);
            // Rows past the window aren't painted.
            assert!(texts.len() < 250, "{width}: {} texts", texts.len());
            assert!(!texts.iter().any(|(t, _)| t.contains("/499/")));
        }
    }
}
