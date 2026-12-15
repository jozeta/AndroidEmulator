//! The table the Processes and Files tabs draw their lists in (and, later,
//! Apps): a sticky header whose titles sort, resizable columns, striped
//! rows as high as the Logcat rows, hover and selection highlight, and a
//! virtualised body. The cells are filled by the caller; device text goes
//! in as plain labels only.

use super::listnav::ListNav;
use egui::{Align, CornerRadius, Id, Layout, Margin, Rect, RichText, Sense, Stroke, Ui};
use egui_extras::{Column, TableBuilder};

/// One column of a table.
#[derive(Debug, Clone, Copy)]
pub struct Col {
    pub title: &'static str,
    /// What the column means, shown when the pointer is on its title.
    pub hover: Option<&'static str>,
    /// The starting width; the column takes the room left when `None`
    /// (one such column per table; it isn't resizable, the others are).
    pub width: Option<f32>,
    /// Numbers: the title and the cells are right-aligned.
    pub numeric: bool,
}

impl Col {
    pub const fn new(title: &'static str, width: f32) -> Col {
        Col {
            title,
            hover: None,
            width: Some(width),
            numeric: false,
        }
    }

    /// The column that takes the room the others leave.
    pub const fn fill(title: &'static str) -> Col {
        Col {
            title,
            hover: None,
            width: None,
            numeric: false,
        }
    }

    pub const fn numeric(self) -> Col {
        Col {
            numeric: true,
            ..self
        }
    }

    pub const fn hover(self, text: &'static str) -> Col {
        Col {
            hover: Some(text),
            ..self
        }
    }
}

/// What one table draws.
pub struct Spec<'a> {
    /// Stable for the table (and its set of columns): the column widths are
    /// kept under it for the session.
    pub id: Id,
    pub columns: &'a [Col],
    /// The column the rows are sorted by, and whether from the biggest.
    pub sort: Option<(usize, bool)>,
    pub rows: usize,
    /// The list has the keyboard: the selection shows more strongly.
    pub keyboard: bool,
    /// Scroll back to the first row (new contents).
    pub scroll_top: bool,
}

/// What happened in a table this pass.
#[derive(Debug)]
pub struct TableOut {
    /// A column title was clicked (index into the columns).
    pub header_clicked: Option<usize>,
    /// A row was clicked, or double-clicked.
    pub clicked: Option<usize>,
    pub double_clicked: Option<usize>,
    /// The pointer is on the rows.
    pub hovered: bool,
    /// The whole table, for the focus ring.
    pub rect: Rect,
    /// The rect of each title, and of each drawn cell (row, column, rect).
    #[cfg(test)]
    pub header: Vec<Rect>,
    #[cfg(test)]
    pub cells: Vec<(usize, usize, Rect)>,
}

impl Default for TableOut {
    fn default() -> Self {
        TableOut {
            header_clicked: None,
            clicked: None,
            double_clicked: None,
            hovered: false,
            rect: Rect::NOTHING,
            #[cfg(test)]
            header: Vec::new(),
            #[cfg(test)]
            cells: Vec::new(),
        }
    }
}

/// Space around a cell's contents: rows end up as high as the Logcat rows.
const CELL_MARGIN: Margin = Margin::symmetric(6, 2);

/// The height of a row's contents (without the cell margin): one line of
/// monospace text plus the same padding the Logcat rows have.
pub fn row_inner_height(ui: &Ui) -> f32 {
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let line = ui.fonts_mut(|f| f.row_height(&font));
    line + ui.spacing().item_spacing.y - CELL_MARGIN.sum().y
}

/// The distance between the tops of two rows.
pub fn row_stride(ui: &Ui) -> f32 {
    row_inner_height(ui) + CELL_MARGIN.sum().y
}

/// The title of a column with the sort arrow when the rows are sorted by it.
pub fn title_text(col: &Col, sorted: Option<bool>) -> String {
    match sorted {
        None => col.title.to_owned(),
        Some(false) => format!("{} ↑", col.title),
        Some(true) => format!("{} ↓", col.title),
    }
}

/// Draws the table; `cell(ui, row, column)` fills each visible cell.
pub fn show(
    ui: &mut Ui,
    spec: &Spec,
    nav: &mut ListNav,
    mut cell: impl FnMut(&mut Ui, usize, usize),
) -> TableOut {
    let mut out = TableOut::default();
    let p = crate::theme::palette_of(ui);
    let selected = nav.selected;
    let stride = row_stride(ui);
    let reveal = nav.reveal_offset(stride, nav.offset, nav.view);
    let scope = ui.scope(|ui| {
        let t = &mut ui.visuals_mut().table;
        t.striped = true;
        t.stripe_fill = Some(p.sidebar.lerp_to_gamma(p.bg, 0.35));
        t.header_fill = p.elevated;
        t.header_stroke = Stroke::new(1.0, p.border);
        t.outer_stroke = Stroke::new(1.0, p.border);
        t.corner_radius = CornerRadius::same(8);
        t.hovered_row_fill = Some(p.elevated.lerp_to_gamma(p.accent, 0.12));
        t.selected_row_fill =
            Some(
                p.accent
                    .gamma_multiply(if spec.keyboard { 0.38 } else { 0.22 }),
            );
        t.resize_stroke = Some(Stroke::new(1.0, p.border));
        t.cell_margin = CELL_MARGIN;
        let inner = row_inner_height(ui);
        let mut builder = TableBuilder::new(ui)
            .id_salt(spec.id)
            .striped(true)
            .sense(Sense::click())
            .resizable(true)
            .auto_shrink([false, false])
            .min_scrolled_height(0.0)
            .cell_layout(Layout::left_to_right(Align::Center));
        if spec.scroll_top {
            builder = builder.vertical_scroll_offset(0.0);
        } else if let Some(y) = reveal {
            builder = builder.vertical_scroll_offset(y);
        }
        for c in spec.columns {
            builder = builder.column(match c.width {
                Some(w) => Column::initial(w).at_least(24.0).clip(true).resizable(true),
                None => Column::remainder()
                    .at_least(80.0)
                    .clip(true)
                    .resizable(false),
            });
        }
        let header_height = inner + 2.0;
        let table = builder.header(header_height, |mut header| {
            for (i, c) in spec.columns.iter().enumerate() {
                let sorted = spec.sort.filter(|(col, _)| *col == i).map(|(_, d)| d);
                let (_, response) = header.col(|ui| {
                    #[cfg(test)]
                    out.header.push(ui.max_rect());
                    let mut text = RichText::new(title_text(c, sorted)).strong();
                    text = if sorted.is_some() {
                        text.color(p.accent)
                    } else {
                        text.color(p.muted)
                    };
                    let layout = if c.numeric {
                        Layout::right_to_left(Align::Center)
                    } else {
                        Layout::left_to_right(Align::Center)
                    };
                    ui.with_layout(layout, |ui| {
                        ui.add(egui::Label::new(text).selectable(false).truncate());
                    });
                });
                let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
                let response = match c.hover {
                    Some(h) => response.on_hover_text(format!("{h}\nClick to sort.")),
                    None => response.on_hover_text("Click to sort."),
                };
                if response.clicked() {
                    out.header_clicked = Some(i);
                }
            }
        });
        let scroll = table.body(|body| {
            body.rows(inner, spec.rows, |mut row| {
                let i = row.index();
                row.set_selected(selected == Some(i));
                for (col, c) in spec.columns.iter().enumerate() {
                    row.col(|ui| {
                        #[cfg(test)]
                        out.cells.push((i, col, ui.max_rect()));
                        // The table tints the text of a selected row; the
                        // cells keep their own colours.
                        ui.visuals_mut().override_text_color = None;
                        // A selectable label would take the row's clicks.
                        ui.style_mut().interaction.selectable_labels = false;
                        if c.numeric {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                cell(ui, i, col);
                            });
                        } else {
                            cell(ui, i, col);
                        }
                    });
                }
                let response = row.response();
                if response.double_clicked() {
                    out.double_clicked = Some(i);
                }
                if response.clicked() || response.double_clicked() {
                    out.clicked = Some(i);
                }
            });
        });
        nav.seen(&scroll);
        out.hovered = ui.rect_contains_pointer(scroll.inner_rect);
    });
    out.rect = scope.response.rect;
    out
}

/// A cell's text in monospace (numbers, modes): digits line up.
pub fn mono(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).monospace()
}

/// Draws a disclosure triangle (pointing right when closed, down when open)
/// in a square as high as the row; returns whether it was clicked.
pub fn disclosure(ui: &mut Ui, open: bool) -> bool {
    let size = egui::vec2(14.0, ui.available_height().max(14.0));
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let p = crate::theme::palette_of(ui);
    let color = if response.hovered() { p.text } else { p.muted };
    let c = rect.center();
    let r = 3.5;
    let points = if open {
        vec![
            egui::pos2(c.x - r, c.y - r * 0.6),
            egui::pos2(c.x + r, c.y - r * 0.6),
            egui::pos2(c.x, c.y + r * 0.8),
        ]
    } else {
        vec![
            egui::pos2(c.x - r * 0.6, c.y - r),
            egui::pos2(c.x + r * 0.8, c.y),
            egui::pos2(c.x - r * 0.6, c.y + r),
        ]
    };
    ui.painter()
        .add(egui::Shape::convex_polygon(points, color, Stroke::NONE));
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(if open { "Collapse" } else { "Expand" })
        .clicked()
}

#[cfg(test)]
pub mod testing {
    //! Headless passes with pointer input, for the table tests.

    use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect, vec2};

    /// The input of one pass in a window of `size`.
    pub fn input(size: (f32, f32), events: Vec<Event>) -> RawInput {
        RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(size.0, size.1))),
            events,
            ..Default::default()
        }
    }

    /// The events of the pass that presses, and of the one that releases,
    /// the primary button at `pos`.
    pub fn click_at(pos: Pos2) -> [Vec<Event>; 2] {
        let button = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        [
            vec![Event::PointerMoved(pos), button(true)],
            vec![button(false)],
        ]
    }
}
