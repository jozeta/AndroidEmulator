//! The table the Processes and Files tabs draw their lists in (and, later,
//! Apps): a sticky header whose titles sort, resizable columns, striped
//! rows as high as the Logcat rows, hover and selection highlight, and a
//! virtualised body. The cells are filled by the caller; device text goes
//! in as plain labels only.

use super::listnav::ListNav;
use egui::{Align, CornerRadius, Id, Layout, Margin, Modifiers, Rect, RichText, Sense, Stroke, Ui};
use egui_extras::{Column, TableBuilder};

/// One column of a table (titles are fixed text, or for a query result the
/// result's own column names).
#[derive(Debug, Clone, Copy)]
pub struct Col<'a> {
    pub title: &'a str,
    /// What the column means, shown when the pointer is on its title.
    pub hover: Option<&'a str>,
    /// The starting width; the column takes the room left when `None`
    /// (one such column per table; it isn't resizable, the others are).
    pub width: Option<f32>,
    /// Numbers: the title and the cells are right-aligned.
    pub numeric: bool,
    /// Which columns go first when the table is too narrow: the highest
    /// number first; the fill column (0) always stays.
    pub priority: u8,
}

impl<'a> Col<'a> {
    pub const fn new(title: &'a str, width: f32) -> Col<'a> {
        Col {
            title,
            hover: None,
            width: Some(width),
            numeric: false,
            priority: 1,
        }
    }

    /// The column that takes the room the others leave.
    pub const fn fill(title: &'a str) -> Col<'a> {
        Col {
            title,
            hover: None,
            width: None,
            numeric: false,
            priority: 0,
        }
    }

    pub const fn numeric(self) -> Col<'a> {
        Col {
            numeric: true,
            ..self
        }
    }

    /// See [`Col::priority`].
    pub const fn priority(self, priority: u8) -> Col<'a> {
        Col { priority, ..self }
    }

    pub const fn hover(self, text: &'a str) -> Col<'a> {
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
    pub columns: &'a [Col<'a>],
    /// What fits ([`fit`], with the same `columns`).
    pub fit: &'a Fit,
    /// The column the rows are sorted by, and whether from the biggest.
    pub sort: Option<(usize, bool)>,
    pub rows: usize,
    /// The list has the keyboard: the selection shows more strongly.
    pub keyboard: bool,
    /// Scroll back to the first row (new contents).
    pub scroll_top: bool,
    /// Scroll so that the last row is in view (a list that follows new rows).
    pub scroll_bottom: bool,
    /// Scroll so that this row is in view, as little as needed (the newest
    /// row of a list that follows new rows); wins over the two above.
    pub scroll_row: Option<usize>,
}

/// What happened in a table this pass.
#[derive(Debug)]
pub struct TableOut {
    /// A column title was clicked (index into the columns).
    pub header_clicked: Option<usize>,
    /// A row was clicked (with the modifiers held), or double-clicked.
    pub clicked: Option<(usize, Modifiers)>,
    pub double_clicked: Option<usize>,
    /// The column (an index into the columns) of the cell that was
    /// clicked or double-clicked, with `clicked`.
    pub clicked_col: Option<usize>,
    /// A row was clicked with the secondary button (its menu opens).
    pub secondary_clicked: Option<usize>,
    /// The row under the pointer.
    pub hovered_row: Option<usize>,
    /// The pointer is on the rows.
    pub hovered: bool,
    /// The whole table, for the focus ring.
    pub rect: Rect,
    /// The columns drawn (indices into the columns).
    pub visible: Vec<usize>,
    /// The rect of each title, and of each drawn cell (row, column, rect).
    #[cfg(test)]
    pub header: Vec<Rect>,
    #[cfg(test)]
    pub cells: Vec<(usize, usize, Rect)>,
    #[cfg(test)]
    pub used: Vec<(usize, usize, Rect, Rect)>,
    /// Where the sort arrow was drawn.
    #[cfg(test)]
    pub arrow: Option<Rect>,
    /// The hover text a cell showed this pass.
    #[cfg(test)]
    pub tip: Option<String>,
}

impl Default for TableOut {
    fn default() -> Self {
        TableOut {
            header_clicked: None,
            clicked: None,
            double_clicked: None,
            clicked_col: None,
            secondary_clicked: None,
            hovered_row: None,
            hovered: false,
            rect: Rect::NOTHING,
            visible: Vec::new(),
            #[cfg(test)]
            used: Vec::new(),
            #[cfg(test)]
            arrow: None,
            #[cfg(test)]
            tip: None,
            #[cfg(test)]
            header: Vec::new(),
            #[cfg(test)]
            cells: Vec::new(),
        }
    }
}

/// The narrowest the fill column gets before other columns are left out.
pub const FILL_MIN: f32 = 120.0;

/// Which columns a table shows, and the room left over for widening them.
#[derive(Debug, Clone, PartialEq)]
pub struct Fit {
    /// The columns drawn (indices into the columns, in order).
    pub visible: Vec<usize>,
    /// Points the resizable columns may grow by together: a column dragged
    /// wider stops before the fill column gets narrower than [`FILL_MIN`].
    pub slack: f32,
}

/// The columns that fit in `width` points: while the starting widths don't
/// fit, the column with the highest priority number is left out, until only
/// the fill column is left.
pub fn fitting_columns(columns: &[Col<'_>], width: f32, scroll_bar: f32) -> Fit {
    // Each column: its width, the cell margin and its separator line.
    let room = |c: &Col| c.width.unwrap_or(FILL_MIN) + CELL_MARGIN.sum().x + 1.0;
    let mut visible: Vec<usize> = (0..columns.len()).collect();
    // The outline (1 point each side) and the scroll bar.
    let need = |v: &[usize]| v.iter().map(|&i| room(&columns[i])).sum::<f32>() + scroll_bar + 2.0;
    while need(&visible) > width {
        let drop = visible
            .iter()
            .enumerate()
            .filter(|(_, i)| columns[**i].width.is_some())
            .max_by_key(|(n, i)| (columns[**i].priority, *n))
            .map(|(n, _)| n);
        match drop {
            Some(n) => {
                visible.remove(n);
            }
            None => break,
        }
    }
    let slack = (width - need(&visible)).max(0.0);
    Fit { visible, slack }
}

/// The columns that fit the room `ui` has left. Compute it once a pass and
/// use it for the table and for whatever names the left-out columns.
pub fn fit(ui: &Ui, columns: &[Col<'_>]) -> Fit {
    let bar = ui.spacing().scroll.allocated_width();
    fitting_columns(columns, ui.available_width(), bar)
}

/// "Sorted by <title>" when the rows are sorted by a column that is left out.
pub fn hidden_sort_hint(columns: &[Col<'_>], visible: &[usize], sort: usize) -> Option<String> {
    (!visible.contains(&sort))
        .then(|| columns.get(sort).map(|c| format!("Sorted by {}", c.title)))
        .flatten()
}

/// Space around a cell's contents: rows end up as high as the Logcat rows.
pub(crate) const CELL_MARGIN: Margin = Margin::symmetric(6, 2);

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

/// Draws the table; `cell(ui, row, column)` fills each visible cell.
pub fn show(
    ui: &mut Ui,
    spec: &Spec,
    nav: &mut ListNav,
    cell: impl FnMut(&mut Ui, usize, usize),
) -> TableOut {
    show_with_hover(ui, spec, nav, cell, |_, _| None::<String>)
}

/// [`show`], and `hover(row, column)` gives the text shown when the
/// pointer rests on a cell (asked only for the cell under the pointer). The
/// cell, not its label, takes the pointer: a label's own hover never shows.
/// The text may be plain or laid out (a `LayoutJob`, `RichText`).
pub fn show_with_hover<T: Into<egui::WidgetText>>(
    ui: &mut Ui,
    spec: &Spec,
    nav: &mut ListNav,
    cell: impl FnMut(&mut Ui, usize, usize),
    hover: impl FnMut(usize, usize) -> Option<T>,
) -> TableOut {
    show_with_menu(ui, spec, nav, cell, hover, None)
}

/// Fills a row's context menu: `(ui, row)`.
pub type RowMenu<'a> = &'a mut dyn FnMut(&mut Ui, usize);

/// [`show_with_hover`], and `menu(ui, row)` fills a row's context menu
/// (a secondary click on the row).
pub fn show_with_menu<T: Into<egui::WidgetText>>(
    ui: &mut Ui,
    spec: &Spec,
    nav: &mut ListNav,
    cell: impl FnMut(&mut Ui, usize, usize),
    hover: impl FnMut(usize, usize) -> Option<T>,
    menu: Option<RowMenu<'_>>,
) -> TableOut {
    show_with_menus(ui, spec, nav, cell, hover, menu, None)
}

/// Fills the context menu of the column titles.
pub type HeaderMenu<'a> = &'a mut dyn FnMut(&mut Ui);

/// [`show_with_menu`], and `header_menu(ui)` fills the context menu of the
/// column titles (a secondary click on a title).
pub fn show_with_menus<T: Into<egui::WidgetText>>(
    ui: &mut Ui,
    spec: &Spec,
    nav: &mut ListNav,
    cell: impl FnMut(&mut Ui, usize, usize),
    hover: impl FnMut(usize, usize) -> Option<T>,
    menu: Option<RowMenu<'_>>,
    header_menu: Option<HeaderMenu<'_>>,
) -> TableOut {
    show_all(ui, spec, nav, cell, hover, menu, header_menu, None)
}

/// Fills one column's part of the filter row under the titles: `(ui,
/// column)`, in a line as high as a text field.
pub type FilterRow<'a> = &'a mut dyn FnMut(&mut Ui, usize);

/// [`show_with_hover`], with a filter row in the header, under the column
/// titles: `filter(ui, column)` fills each column's part (aligned with it
/// and as wide). A title still sorts on a click; the filter row doesn't.
pub fn show_with_filter_row<T: Into<egui::WidgetText>>(
    ui: &mut Ui,
    spec: &Spec,
    nav: &mut ListNav,
    cell: impl FnMut(&mut Ui, usize, usize),
    hover: impl FnMut(usize, usize) -> Option<T>,
    filter: FilterRow<'_>,
) -> TableOut {
    show_all(ui, spec, nav, cell, hover, None, None, Some(filter))
}

#[allow(clippy::too_many_arguments)]
fn show_all<T: Into<egui::WidgetText>>(
    ui: &mut Ui,
    spec: &Spec,
    nav: &mut ListNav,
    mut cell: impl FnMut(&mut Ui, usize, usize),
    mut hover: impl FnMut(usize, usize) -> Option<T>,
    mut menu: Option<RowMenu<'_>>,
    mut header_menu: Option<HeaderMenu<'_>>,
    mut filter: Option<FilterRow<'_>>,
) -> TableOut {
    let mut out = TableOut::default();
    let p = crate::theme::palette_of(ui);
    let stride = row_stride(ui);
    let reveal = nav.reveal_offset(stride, nav.offset, nav.view);
    let visible = spec.fit.visible.clone();
    let resizable = visible
        .iter()
        .filter(|&&i| spec.columns[i].width.is_some())
        .count()
        .max(1);
    let grow = spec.fit.slack / resizable as f32;
    #[cfg(test)]
    {
        out.header = vec![Rect::NOTHING; spec.columns.len()];
    }
    // The widths are kept per set of columns shown.
    let mask = visible.iter().fold(0u64, |m, &i| m | (1 << (i % 64)));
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
        // A filter row under the titles makes the header a field higher.
        let filter_height = if filter.is_some() {
            ui.spacing().interact_size.y + 4.0
        } else {
            0.0
        };
        let mut builder = TableBuilder::new(ui)
            .id_salt((spec.id, mask))
            .striped(true)
            .sense(Sense::click())
            .resizable(true)
            .auto_shrink([false, false])
            .min_scrolled_height(0.0)
            .cell_layout(Layout::left_to_right(Align::Center));
        if let Some(row) = spec.scroll_row {
            // egui brings the row into view by its real place (header and
            // spacing included), taking over any scroll still animating.
            builder = builder.scroll_to_row(row, None);
        } else if spec.scroll_top {
            builder = builder.vertical_scroll_offset(0.0);
        } else if spec.scroll_bottom {
            let end = (spec.rows as f32 * stride - nav.view).max(0.0);
            builder = builder.vertical_scroll_offset(end);
        } else if let Some(y) = reveal {
            builder = builder.vertical_scroll_offset(y);
        }
        for c in visible.iter().map(|&i| &spec.columns[i]) {
            builder = builder.column(match c.width {
                Some(w) => Column::initial(w)
                    .range(20.0..=w + grow)
                    .clip(true)
                    .resizable(true),
                None => Column::remainder()
                    .at_least(FILL_MIN)
                    .clip(true)
                    .resizable(false),
            });
        }
        let header_height = inner + 2.0 + filter_height;
        let table = builder.header(header_height, |mut header| {
            for (i, c) in visible.iter().map(|&i| (i, &spec.columns[i])) {
                let sorted = spec.sort.filter(|(col, _)| *col == i).map(|(_, d)| d);
                let mut title_band = Rect::EVERYTHING;
                let (_, response) = header.col(|ui| {
                    let full = ui.max_rect();
                    let mut title_ui = match filter.as_mut() {
                        None => None,
                        Some(f) => {
                            let split = full.max.y - filter_height;
                            title_band =
                                Rect::from_min_max(full.min, egui::pos2(full.max.x, split));
                            let below = Rect::from_min_max(egui::pos2(full.min.x, split), full.max);
                            ui.scope_builder(
                                egui::UiBuilder::new()
                                    .max_rect(below)
                                    .layout(Layout::left_to_right(Align::Center)),
                                |ui| {
                                    // The fields take their clicks; a click
                                    // here never sorts.
                                    ui.style_mut().interaction.selectable_labels = false;
                                    f(ui, i);
                                },
                            );
                            Some(
                                ui.new_child(
                                    egui::UiBuilder::new()
                                        .max_rect(title_band)
                                        .layout(Layout::left_to_right(Align::Center)),
                                ),
                            )
                        }
                    };
                    let ui = title_ui.as_mut().unwrap_or(ui);
                    #[cfg(test)]
                    {
                        out.header[i] = ui.max_rect();
                    }
                    let color = if sorted.is_some() { p.accent } else { p.muted };
                    let title = egui::Label::new(RichText::new(c.title).strong().color(color))
                        .selectable(false)
                        .truncate();
                    // The arrow is drawn first and never truncated: in a
                    // narrow column the title gives way, not the arrow.
                    ui.spacing_mut().item_spacing.x = 2.0;
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(descending) = sorted {
                            let arrow = ui.add(
                                egui::Label::new(
                                    RichText::new(if descending { "↓" } else { "↑" })
                                        .strong()
                                        .color(color),
                                )
                                .selectable(false),
                            );
                            #[cfg(test)]
                            {
                                out.arrow = Some(arrow.rect);
                            }
                            #[cfg(not(test))]
                            let _ = arrow;
                        }
                        if c.numeric {
                            ui.add(title);
                        } else {
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                ui.add(title);
                            });
                        }
                    });
                });
                let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
                let response = match c.hover {
                    Some(h) => response.on_hover_text(format!("{h}\nClick to sort.")),
                    None => response.on_hover_text("Click to sort."),
                };
                if let Some(m) = header_menu.as_mut() {
                    response.context_menu(|ui| m(ui));
                }
                let on_title = response
                    .interact_pointer_pos()
                    .or_else(|| response.hover_pos())
                    .is_none_or(|at| title_band.contains(at));
                if response.clicked() && on_title {
                    out.header_clicked = Some(i);
                }
            }
        });
        let scroll = table.body(|body| {
            body.rows(inner, spec.rows, |mut row| {
                let i = row.index();
                row.set_selected(nav.is_selected(i));
                let mut pointer_col = None;
                for (col, c) in visible.iter().map(|&i| (i, &spec.columns[i])) {
                    #[cfg(test)]
                    let cell_rect = std::cell::Cell::new(Rect::NOTHING);
                    let (_used, cell_response) = row.col(|ui| {
                        #[cfg(test)]
                        cell_rect.set(ui.max_rect());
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
                    #[cfg(test)]
                    out.used.push((i, col, cell_rect.get(), _used));
                    if cell_response.contains_pointer() {
                        pointer_col = Some(col);
                    }
                    if cell_response.hovered()
                        && let Some(tip) = hover(i, col)
                    {
                        let tip: egui::WidgetText = tip.into();
                        #[cfg(test)]
                        {
                            out.tip = Some(tip.text().to_owned());
                        }
                        cell_response.on_hover_text(tip);
                    }
                }
                let response = row.response();
                if response.secondary_clicked() {
                    out.secondary_clicked = Some(i);
                }
                if response.contains_pointer() {
                    out.hovered_row = Some(i);
                }
                if let Some(menu) = menu.as_mut() {
                    response.context_menu(|ui| menu(ui, i));
                }
                if response.double_clicked() {
                    out.double_clicked = Some(i);
                }
                if response.clicked() || response.double_clicked() {
                    out.clicked = Some((i, response.ctx.input(|input| input.modifiers)));
                    out.clicked_col = pointer_col;
                }
            });
        });
        nav.seen(&scroll);
        out.hovered = ui.rect_contains_pointer(scroll.inner_rect);
    });
    out.rect = scope.response.rect;
    out.visible = visible;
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

    /// The events of the pass that presses, and of the one that releases,
    /// the secondary button at `pos` (a right click).
    pub fn right_click_at(pos: Pos2) -> [Vec<Event>; 2] {
        let button = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Secondary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        [
            vec![Event::PointerMoved(pos), button(true)],
            vec![button(false)],
        ]
    }

    /// The events of four passes that drag the primary button from `from`
    /// by `dx` points to the right.
    pub fn drag(from: Pos2, dx: f32) -> [Vec<Event>; 4] {
        let to = from + vec2(dx, 0.0);
        let button = |pos, pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        [
            vec![Event::PointerMoved(from), button(from, true)],
            vec![Event::PointerMoved(from + vec2(dx / 2.0, 0.0))],
            vec![Event::PointerMoved(to)],
            vec![button(to, false)],
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COLUMNS: [Col<'static>; 2] = [Col::new("Name", 120.0), Col::fill("Value")];

    /// A table of three rows used as the callers use it: a row click gives
    /// the list the keyboard (`nav.click`), and Enter while it has it picks
    /// the selected row. The row picked this pass, and the table's output.
    fn pass(
        ctx: &egui::Context,
        nav: &mut ListNav,
        events: Vec<egui::Event>,
    ) -> (Option<usize>, TableOut) {
        let mut picked = None;
        let mut out = None;
        let mut input = testing::input((600.0, 400.0), events);
        input.focused = true;
        let mut output = ctx.run_ui(input, |ui| {
            let keys = if nav.focused {
                ui.input_mut(|i| nav.take_keys(i, 3, 8))
            } else {
                Default::default()
            };
            if keys.activate {
                picked = nav.selected;
            }
            let fit = fit(ui, &COLUMNS);
            let spec = Spec {
                id: Id::unique("keyboard-table"),
                columns: &COLUMNS,
                fit: &fit,
                sort: Some((0, false)),
                rows: 3,
                keyboard: nav.focused,
                scroll_top: false,
                scroll_bottom: false,
                scroll_row: None,
            };
            let t = show(ui, &spec, nav, |ui, row, col| {
                ui.label(format!("r{row}c{col}"));
            });
            if let Some((row, mods)) = t.clicked {
                nav.click(row, mods);
                picked = Some(row);
            }
            out = Some(t);
        });
        output.textures_delta.clear();
        (picked, out.expect("drawn"))
    }

    fn key(key: egui::Key, pressed: bool) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    /// Presses and releases `k`; the row picked on either pass.
    fn press(ctx: &egui::Context, nav: &mut ListNav, k: egui::Key) -> Option<usize> {
        let (a, _) = pass(ctx, nav, vec![key(k, true)]);
        let (b, _) = pass(ctx, nav, vec![key(k, false)]);
        a.or(b)
    }

    #[test]
    fn a_keyboard_alone_reaches_and_picks_a_row() {
        let ctx = egui::Context::default();
        let mut nav = ListNav::default();
        let (_, first) = pass(&ctx, &mut nav, vec![]);
        let row0: Vec<Rect> = first
            .cells
            .iter()
            .filter(|(row, _, _)| *row == 0)
            .map(|(_, _, r)| *r)
            .collect();
        assert!(!row0.is_empty(), "the rows are drawn");
        // Tab until the focus is on a cell of the first row.
        let mut in_row = false;
        for _ in 0..12 {
            press(&ctx, &mut nav, egui::Key::Tab);
            let on_row0 = ctx.memory(|m| m.focused()).is_some_and(|id| {
                ctx.read_response(id)
                    .is_some_and(|r| row0.iter().any(|c| c.intersects(r.rect.shrink(1.0))))
            });
            if on_row0 {
                in_row = true;
                break;
            }
        }
        assert!(in_row, "Tab reaches a row of the table");
        // An arrow, then Enter: a row is picked, the one below.
        press(&ctx, &mut nav, egui::Key::ArrowDown);
        let picked = press(&ctx, &mut nav, egui::Key::Enter);
        assert_eq!(picked, Some(1), "the keyboard alone picks a row");
        // From there the list has the keyboard: down once more, Enter.
        assert!(nav.focused);
        press(&ctx, &mut nav, egui::Key::ArrowDown);
        assert_eq!(press(&ctx, &mut nav, egui::Key::Enter), Some(2));
    }
}
