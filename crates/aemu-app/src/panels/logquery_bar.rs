//! The Logcat query bar and the filter model behind it: the level, the query
//! text (see [`aemu_core::LogQuery`] for the language), the app picker, the
//! saved filters and the jump between crashes. Queries are typed by the user
//! and matched against untrusted log lines; errors are shown as plain text.

use super::context::package_picker;
use super::logbuffer::MARKER_TAG;
use super::logcat::{LEVELS, LogcatView, level_name};
use crate::widgets::{muted, text_menu_button, truncate};
use aemu_core::{
    Command, IsKey, LineFacts, LogLevel, LogLine, LogQuery, MAX_QUERY_CHARS, QueryError,
    SavedFilter, TokenMeaning, query_tokens, token_meaning,
};
use egui::{ComboBox, RichText, TextEdit, Ui};
use std::time::{Duration, Instant};

/// What the query field says when it is empty.
pub const QUERY_HINT: &str = "tag:Foo -message:noise level:warn age:5m is:crash";
/// The longest saved filter name the field accepts (the core checks too).
const NAME_LIMIT: usize = 40;
/// How long typing must pause before the view is rebuilt.
pub const QUERY_DEBOUNCE: Duration = Duration::from_millis(150);
/// Characters of a bad token shown in the hint under the field.
const TOKEN_SHOWN: usize = 30;

/// The letter drawn in the circle of the help icon at the end of a query
/// field (egui's fonts have no ⓘ, so the circle is drawn).
pub const INFO_ICON: &str = "i";
/// What the help icon is called (screen readers).
pub const INFO_LABEL: &str = "Query help";

/// A query language's help as hover text: one line per key (from the
/// parser's own keys), then words, negation and quotes.
pub fn query_help_text(lines: &[(String, String)]) -> String {
    let mut text = String::from("Words are separated by spaces and all must match.\n");
    for (example, what) in lines {
        text.push_str(&format!("\n{example}   {what}"));
    }
    text
}

/// The Logcat query's help text.
pub fn log_help_text() -> String {
    query_help_text(&aemu_core::log_query_help())
}

/// The width an [`info_icon`] takes, for the field before it.
pub fn info_icon_width(ui: &Ui) -> f32 {
    ui.spacing().interact_size.y + ui.spacing().item_spacing.x
}

/// The ⓘ icon at the end of a query field: `help` on hover, and kept open
/// by a click or tap (nothing only works on hover).
pub fn info_icon(ui: &mut Ui, help: &str) {
    let side = ui.spacing().interact_size.y;
    let (rect, response) = ui.allocate_exact_size(egui::vec2(side, side), egui::Sense::click());
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), INFO_LABEL));
    let p = crate::theme::palette_of(ui);
    let color = if response.hovered() {
        p.accent
    } else {
        p.muted
    };
    let painter = ui.painter_at(rect.expand(1.0));
    painter.circle_stroke(rect.center(), side * 0.36, egui::Stroke::new(1.3, color));
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        INFO_ICON,
        egui::FontId::proportional(side * 0.5),
        color,
    );
    let open_id = response.id.with("open");
    let mut open = ui.data(|d| d.get_temp::<bool>(open_id).unwrap_or(false));
    if response.clicked() {
        open = !open;
        ui.data_mut(|d| d.insert_temp(open_id, open));
    }
    let response = response.on_hover_cursor(egui::CursorIcon::Help);
    if open {
        response.show_tooltip_text(help.to_string());
    } else {
        response.on_hover_text(help.to_string());
    }
}

/// The part of the filter the user edits and the cache is keyed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFilter {
    pub min_level: LogLevel,
    pub query_text: String,
}

impl Default for LogFilter {
    fn default() -> Self {
        LogFilter {
            min_level: LogLevel::Verbose,
            query_text: String::new(),
        }
    }
}

/// What a cached view of the log belongs to: when any part changes, the view
/// is built again. `generation` is the newest line's time while the query
/// measures age against it, else 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterKey {
    level: LogLevel,
    text: String,
    context: Option<String>,
    generation: u64,
}

/// The filter with its query compiled. The text is parsed again only when it
/// (or the app context) changes, not on every frame.
#[derive(Debug, Clone, Default)]
pub struct ActiveFilter {
    pub filter: LogFilter,
    context: Option<String>,
    /// `package:mine` for the context, unless the query names a package.
    scope: LogQuery,
    query: LogQuery,
    errors: Vec<QueryError>,
    parsed_for: Option<(String, Option<String>)>,
    #[cfg(test)]
    parses: u32,
}

impl ActiveFilter {
    /// Compiles the query again if its text or `context` (the app the tabs
    /// are scoped to) changed since the last call.
    pub fn refresh(&mut self, context: Option<&str>) {
        if self
            .parsed_for
            .as_ref()
            .is_some_and(|(t, c)| *t == self.filter.query_text && c.as_deref() == context)
        {
            return;
        }
        let (query, errors) = LogQuery::parse(&self.filter.query_text, context);
        self.query = query;
        self.errors = errors;
        self.scope = match context {
            Some(_) if !has_package_token(&self.filter.query_text) => {
                LogQuery::parse("package:mine", context).0
            }
            _ => LogQuery::default(),
        };
        self.context = context.map(str::to_owned);
        self.parsed_for = Some((self.filter.query_text.clone(), self.context.clone()));
        #[cfg(test)]
        {
            self.parses += 1;
        }
    }

    /// The tokens of the query that could not be used.
    pub fn errors(&self) -> &[QueryError] {
        &self.errors
    }

    #[cfg(test)]
    pub fn parses(&self) -> u32 {
        self.parses
    }

    /// The key of the view this filter gives when the newest line is at
    /// `newest_ms`.
    pub fn key(&self, newest_ms: u64) -> FilterKey {
        FilterKey {
            level: self.filter.min_level,
            text: self.filter.query_text.clone(),
            context: self.context.clone(),
            generation: self.generation(newest_ms),
        }
    }

    /// Whether `key` is [`key`](Self::key) for `newest_ms`, compared without
    /// building one (this runs every frame).
    pub fn is_key(&self, key: &FilterKey, newest_ms: u64) -> bool {
        key.level == self.filter.min_level
            && key.text == self.filter.query_text
            && key.context == self.context
            && key.generation == self.generation(newest_ms)
    }

    fn generation(&self, newest_ms: u64) -> u64 {
        if self.query.has_age() { newest_ms } else { 0 }
    }

    /// Whether the query asks for crashes or ANRs, which show whole.
    pub fn selects_groups(&self) -> bool {
        self.query.selects_groups()
    }

    /// Whether `line` is shown. The notes the tab adds itself always are.
    pub fn accepts(&self, line: &LogLine, facts: &dyn LineFacts, newest_ms: u64) -> bool {
        line.tag == MARKER_TAG
            || (line.level >= self.filter.min_level
                && self.scope.matches(line, facts, newest_ms)
                && self.query.matches(line, facts, newest_ms))
    }
}

/// Whether the text has a `package:` token (of any kind).
fn has_package_token(text: &str) -> bool {
    text.split_whitespace().any(is_package_token)
}

fn is_package_token(token: &str) -> bool {
    token
        .get(..8)
        .is_some_and(|k| k.eq_ignore_ascii_case("package:"))
}

/// The package a `package:` token of the text names (not `mine`, not a
/// negated token).
pub fn package_token(text: &str) -> Option<String> {
    text.split_whitespace()
        .filter(|t| is_package_token(t))
        .map(|t| &t[8..])
        .find(|v| !v.is_empty() && !v.eq_ignore_ascii_case("mine"))
        .map(str::to_owned)
}

/// The text with its `package:` tokens replaced by one for `package`, or
/// removed for `None`.
pub fn set_package_token(text: &str, package: Option<&str>) -> String {
    let mut parts: Vec<String> = text
        .split_whitespace()
        .filter(|t| !is_package_token(t))
        .map(str::to_owned)
        .collect();
    if let Some(p) = package {
        parts.push(format!("package:{p}"));
    }
    parts.join(" ")
}

/// The quick filters: chips that add or remove one token of the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickFilter {
    Errors,
    Warnings,
    Crashes,
    Secrets,
}

impl QuickFilter {
    pub const ALL: [QuickFilter; 4] = [
        QuickFilter::Errors,
        QuickFilter::Warnings,
        QuickFilter::Crashes,
        QuickFilter::Secrets,
    ];

    /// The token the chip adds.
    pub fn token(self) -> &'static str {
        match self {
            QuickFilter::Errors => "level:error",
            QuickFilter::Warnings => "level:warn",
            QuickFilter::Crashes => "is:crash",
            QuickFilter::Secrets => "is:secret",
        }
    }

    fn meaning(self) -> TokenMeaning {
        match self {
            QuickFilter::Errors => TokenMeaning::Level(LogLevel::Error),
            QuickFilter::Warnings => TokenMeaning::Level(LogLevel::Warn),
            QuickFilter::Crashes => TokenMeaning::Is(IsKey::Crash),
            QuickFilter::Secrets => TokenMeaning::Is(IsKey::Secret),
        }
    }

    fn label(self) -> &'static str {
        match self {
            QuickFilter::Errors => "Errors",
            QuickFilter::Warnings => "Warnings",
            QuickFilter::Crashes => "Crashes",
            QuickFilter::Secrets => "Secrets",
        }
    }

    fn hover(self) -> &'static str {
        match self {
            QuickFilter::Errors => "Show errors and worse (adds level:error to the query)",
            QuickFilter::Warnings => "Show warnings and worse (adds level:warn to the query)",
            QuickFilter::Crashes => "Show crashes with their whole stack (adds is:crash)",
            QuickFilter::Secrets => "Show lines that look like they hold a secret",
        }
    }

    /// Whether the chip's level replaces any other plain `level:` token.
    fn is_level(self) -> bool {
        matches!(self.meaning(), TokenMeaning::Level(_))
    }
}

/// Whether the query `text` has the token of `quick`, as the parser reads
/// it (`level:e` is Errors; `-is:secret` is not Secrets).
pub fn has_quick(text: &str, quick: QuickFilter) -> bool {
    query_tokens(text)
        .iter()
        .any(|t| token_meaning(t) == Some(quick.meaning()))
}

/// `text` with the token of `quick` removed if it has it, else added at the
/// end. Turning a level chip on removes the other plain `level:` tokens
/// (Errors and Warnings exclude each other). Other tokens stay as typed.
pub fn toggle_quick_token(text: &str, quick: QuickFilter) -> String {
    let on = has_quick(text, quick);
    let mut parts: Vec<String> = query_tokens(text)
        .into_iter()
        .filter(|t| match token_meaning(t) {
            Some(m) if m == quick.meaning() => false,
            Some(TokenMeaning::Level(_)) => on || !quick.is_level(),
            _ => true,
        })
        .collect();
    if !on {
        parts.push(quick.token().to_owned());
    }
    parts.join(" ")
}

/// What the bar remembers between frames.
#[derive(Debug, Default)]
pub struct BarState {
    /// The name being typed for "Save query".
    pub save_name: String,
    /// A saved filter whose deletion waits for a confirmation.
    pub confirm_delete: Option<String>,
    /// What the field shows while the user types, until the view follows.
    draft: Option<String>,
    /// When the draft last changed.
    draft_at: Option<Instant>,
    /// What is wrong with the draft (shown at once).
    draft_errors: Vec<QueryError>,
    /// The name sent to the core and not confirmed yet.
    pending_name: Option<String>,
}

impl LogcatView {
    /// Compiles the query again if its text or the app context changed.
    pub fn refresh_filter(&mut self) {
        self.active.refresh(self.context.as_deref());
    }

    /// The user typed: the field shows `text` and its problems are listed
    /// now; the view follows once typing pauses (see
    /// [`settle_query`](Self::settle_query)).
    pub fn edit_query(&mut self, text: &str, now: Instant) {
        self.bar.draft_errors = LogQuery::parse(text, self.context.as_deref()).1;
        self.bar.draft = Some(text.to_owned());
        self.bar.draft_at = Some(now);
    }

    /// Makes the typed query the one the view uses when typing has paused for
    /// [`QUERY_DEBOUNCE`]. True if the query changed.
    pub fn settle_query(&mut self, now: Instant) -> bool {
        let waited = self
            .bar
            .draft_at
            .is_some_and(|at| now.saturating_duration_since(at) >= QUERY_DEBOUNCE);
        waited && self.settle_now()
    }

    /// [`settle_query`](Self::settle_query) without the wait.
    pub(super) fn settle_now(&mut self) -> bool {
        self.bar.draft_at = None;
        match self.bar.draft.take() {
            Some(text) if text != self.active.filter.query_text => {
                self.set_query(&text);
                true
            }
            _ => false,
        }
    }

    /// Sets the query the view uses (nothing is being typed any more). The
    /// selection pointed into the old view, so it goes.
    pub fn set_query(&mut self, text: &str) {
        self.bar.draft = None;
        self.bar.draft_at = None;
        self.active.filter.query_text = text.to_owned();
        self.clear_selection();
        self.refresh_filter();
    }

    /// The text the field shows.
    fn field_text(&self) -> &str {
        self.bar
            .draft
            .as_deref()
            .unwrap_or(&self.active.filter.query_text)
    }

    /// Whether the chip `quick` is on: its token is in the query the field
    /// shows (typed by hand or added by the chip).
    pub fn quick_on(&self, quick: QuickFilter) -> bool {
        has_quick(self.field_text(), quick)
    }

    /// Whether the chip `quick` can be clicked. Secrets can't be turned on
    /// while no line looks like it holds one, but can always be turned off.
    pub fn quick_enabled(&self, quick: QuickFilter) -> bool {
        quick != QuickFilter::Secrets || self.buffer.secret_lines() > 0 || self.quick_on(quick)
    }

    /// A chip was clicked: adds or removes its token in the query the field
    /// shows, keeping the rest of what was typed.
    pub fn toggle_quick(&mut self, quick: QuickFilter) {
        let text = toggle_quick_token(self.field_text(), quick);
        self.set_query(&text);
    }

    /// Whether anything filters the view: a query (also one being typed) or a
    /// level above Verbose.
    pub fn is_filtered(&self) -> bool {
        !self.field_text().trim().is_empty() || self.active.filter.min_level != LogLevel::Verbose
    }

    /// Clear filters: no query, every level.
    pub fn clear_filters(&mut self) {
        self.active.filter.min_level = LogFilter::default().min_level;
        self.set_query("");
    }

    /// What is wrong with the query as it is typed.
    pub fn query_errors(&self) -> &[QueryError] {
        if self.bar.draft.is_some() {
            &self.bar.draft_errors
        } else {
            self.active.errors()
        }
    }

    /// Whether the query in the field can be saved: not empty, no problems.
    pub fn can_save_query(&self) -> bool {
        !self.field_text().trim().is_empty() && self.query_errors().is_empty()
    }

    /// Empties the log view, and the selection with it.
    pub fn clear_view(&mut self) {
        self.buffer.clear();
        self.clear_selection();
    }

    /// The saved queries (the core's) changed. A name sent to be saved is
    /// forgotten once the core lists it; until then, and after a refusal, it
    /// stays in the field.
    pub fn set_saved_filters(&mut self, filters: &[SavedFilter]) {
        if self.saved == filters {
            return;
        }
        self.saved = filters.to_vec();
        if let Some(name) = &self.bar.pending_name
            && self.saved.iter().any(|f| f.name.eq_ignore_ascii_case(name))
        {
            self.bar.pending_name = None;
            self.bar.save_name.clear();
        }
    }

    /// Asks the core to save the current query as `name`. False (nothing
    /// sent) when the name or the query is empty or the query has problems.
    pub fn save_filter(&mut self, name: &str, out: &mut Vec<Command>) -> bool {
        self.settle_now();
        self.refresh_filter();
        let (name, query) = (name.trim(), self.active.filter.query_text.trim());
        if name.is_empty() || query.is_empty() || !self.active.errors().is_empty() {
            return false;
        }
        out.push(Command::SaveFilter(SavedFilter {
            name: name.to_owned(),
            query: query.to_owned(),
        }));
        self.bar.pending_name = Some(name.to_owned());
        true
    }

    pub fn delete_filter(&mut self, name: &str, out: &mut Vec<Command>) {
        out.push(Command::DeleteFilter(name.to_owned()));
    }

    /// Puts a saved filter's query into the field.
    pub fn apply_saved(&mut self, filter: &SavedFilter) {
        self.set_query(&filter.query);
    }

    /// Selects the next (or previous) crash or ANR in the view, from the
    /// selected line or, with none selected, the newest. False if there is none.
    fn jump_to_crash(&mut self, forward: bool) -> bool {
        let from = self
            .nav
            .selected
            .and_then(|row| self.buffer.shown().get(row))
            .map_or(usize::MAX, |s| s.index);
        let found = if from == usize::MAX {
            self.buffer.jump_crash(usize::MAX, false)
        } else {
            self.buffer.jump_crash(from, forward)
        };
        let Some(row) = found.and_then(|i| self.buffer.row_of(i)) else {
            return false;
        };
        self.select_row(row);
        self.nav.reveal = true;
        true
    }

    /// The bar: level and query on one row, the app, saved filters, Syntax and
    /// the crash buttons on the next, and a hint when part of the query can't
    /// be used.
    pub(super) fn query_bar(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let level_before = self.active.filter.min_level;
        ui.horizontal(|ui| {
            ComboBox::from_id_salt(("logcat-level", id))
                .width(84.0)
                .selected_text(level_name(self.active.filter.min_level))
                .show_ui(ui, |ui| {
                    for level in LEVELS {
                        ui.selectable_value(
                            &mut self.active.filter.min_level,
                            level,
                            level_name(level),
                        );
                    }
                })
                .response
                .on_hover_text("Show this level and above");
            let mut text = self.field_text().to_owned();
            let edited = ui
                .add(
                    TextEdit::singleline(&mut text)
                        .hint_text(QUERY_HINT)
                        .char_limit(MAX_QUERY_CHARS)
                        .desired_width((ui.available_width() - info_icon_width(ui)).max(120.0)),
                )
                .changed();
            if edited {
                self.edit_query(&text, Instant::now());
            }
            info_icon(ui, &log_help_text());
        });
        if self.active.filter.min_level != level_before {
            // The rows the selection pointed at are another view now.
            self.clear_selection();
        }
        if self.settle_query(Instant::now()) {
            ui.ctx().request_repaint();
        } else if self.bar.draft_at.is_some() {
            ui.ctx().request_repaint_after(QUERY_DEBOUNCE);
        }
        self.refresh_filter();
        if let Some(first) = self.query_errors().first() {
            let more = self.query_errors().len() - 1;
            let text = format!(
                "{}: {}{}",
                truncate(&first.token, TOKEN_SHOWN),
                first.reason,
                if more > 0 {
                    format!(" (and {more} more)")
                } else {
                    String::new()
                }
            );
            let color = crate::theme::palette_of(ui).bad_text;
            ui.label(RichText::new(text).color(color).small());
        }
        self.quick_filters(ui);
        ui.horizontal_wrapped(|ui| {
            self.app_picker(ui, id);
            self.saved_menu(ui, out);
            let any = self.buffer.has_crash();
            for (label, forward) in [("Previous crash", false), ("Next crash", true)] {
                let button = ui
                    .add_enabled(any, egui::Button::new(label))
                    .on_hover_text("Jump between crashes and ANRs in the view")
                    .on_disabled_hover_text("No crash or ANR in the view");
                if button.clicked() {
                    self.jump_to_crash(forward);
                }
            }
        });
        self.confirm_delete_row(ui, out);
    }

    /// The quick filters (Errors, Warnings, Crashes, Secrets with its count)
    /// and Clear filters. Each chip adds or removes its token in the query.
    fn quick_filters(&mut self, ui: &mut Ui) {
        let p = crate::theme::palette_of(ui);
        ui.horizontal_wrapped(|ui| {
            for quick in QuickFilter::ALL {
                let on = self.quick_on(quick);
                let secrets = quick == QuickFilter::Secrets;
                let text = if secrets {
                    let label = RichText::new(self.buffer.secret_chip_label());
                    if self.buffer.secret_lines() > 0 {
                        label.color(p.warn_text)
                    } else {
                        label
                    }
                } else {
                    RichText::new(quick.label())
                };
                let hover = if secrets {
                    self.buffer.secret_hover()
                } else {
                    quick.hover().to_owned()
                };
                let chip = ui
                    .add_enabled(
                        self.quick_enabled(quick),
                        egui::Button::selectable(on, text),
                    )
                    .on_hover_text(hover)
                    .on_disabled_hover_text("No line looks like it holds a secret");
                if chip.clicked() {
                    self.toggle_quick(quick);
                }
            }
            let clear = ui
                .add_enabled(self.is_filtered(), egui::Button::new("×"))
                .on_hover_text("Clear filters")
                .on_disabled_hover_text("Clear filters (nothing is filtered)");
            if clear.clicked() {
                self.clear_filters();
            }
        });
    }

    /// The app picker: sets the `package:` token of the query.
    fn app_picker(&mut self, ui: &mut Ui, id: &str) {
        let packages = self.buffer.apps_seen();
        let mut current = package_token(self.field_text());
        ui.add_enabled_ui(!packages.is_empty() || current.is_some(), |ui| {
            if package_picker(ui, ("logcat-package", id), &packages, &mut current) {
                let text = set_package_token(self.field_text(), current.as_deref());
                self.set_query(&text);
            }
        })
        .response
        .on_hover_text("Show one app's lines (adds package: to the query)")
        .on_disabled_hover_text("No app has written to the log yet");
    }

    fn saved_menu(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        text_menu_button(ui, "Saved", |ui| {
            if self.saved.is_empty() {
                muted(ui, "No saved queries yet");
            }
            let saved = self.saved.clone();
            for filter in &saved {
                ui.horizontal(|ui| {
                    if ui
                        .button(truncate(&filter.name, NAME_LIMIT))
                        .on_hover_text(truncate(&filter.query, 120))
                        .clicked()
                    {
                        self.apply_saved(filter);
                        ui.close();
                    }
                    if ui
                        .small_button("x")
                        .on_hover_text("Delete this saved query")
                        .clicked()
                    {
                        self.bar.confirm_delete = Some(filter.name.clone());
                        ui.close();
                    }
                });
            }
            ui.separator();
            ui.add(
                TextEdit::singleline(&mut self.bar.save_name)
                    .hint_text("Name for this query")
                    .char_limit(NAME_LIMIT),
            );
            let named = !self.bar.save_name.trim().is_empty();
            let ready = named && self.can_save_query();
            let why = if !named || self.field_text().trim().is_empty() {
                "Type a query and a name first"
            } else {
                "Fix the query first"
            };
            if ui
                .add_enabled(ready, egui::Button::new("Save query"))
                .on_disabled_hover_text(why)
                .clicked()
            {
                // The name stays until the core lists the query.
                let name = self.bar.save_name.clone();
                self.save_filter(&name, out);
                ui.close();
            }
        })
        .response
        .on_hover_text("Saved queries");
    }

    fn confirm_delete_row(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        let Some(name) = self.bar.confirm_delete.clone() else {
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Delete the saved query \"{}\"?",
                truncate(&name, 30)
            ));
            if ui.button("Delete").clicked() {
                self.delete_filter(&name, out);
                self.bar.confirm_delete = None;
            }
            if ui.button("Cancel").clicked() {
                self.bar.confirm_delete = None;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_help_names_every_key_and_is_secret() {
        let help = log_help_text();
        for key in aemu_core::LOG_QUERY_KEYS {
            assert!(help.contains(&format!("{key}:")), "{key} in {help}");
        }
        for v in aemu_core::LOG_IS_VALUES {
            assert!(help.contains(&format!("is:{v}")), "is:{v} in {help}");
        }
        assert!(help.contains("is:secret"));
    }

    #[test]
    fn the_info_icon_is_in_eguis_fonts() {
        use egui::epaint::text::{FontDefinitions, Fonts, TextOptions};
        let mut fonts = Fonts::new(TextOptions::default(), FontDefinitions::default());
        let mut view = fonts.with_pixels_per_point(1.0);
        assert!(view.has_glyphs(&egui::FontId::proportional(16.0), INFO_ICON));
    }
}
