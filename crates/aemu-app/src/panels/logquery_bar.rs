//! The Logcat query bar and the filter model behind it: the level, the query
//! text (see [`aemu_core::LogQuery`] for the language), the app picker, the
//! saved filters and the jump between crashes. Queries are typed by the user
//! and matched against untrusted log lines; errors are shown as plain text.

use super::context::package_picker;
use super::logbuffer::MARKER_TAG;
use super::logcat::{LEVELS, LogcatView, level_name};
use crate::widgets::{muted, truncate};
use aemu_core::{
    Command, LineFacts, LogLevel, LogLine, LogQuery, MAX_QUERY_CHARS, QueryError, SavedFilter,
};
use egui::{ComboBox, RichText, TextEdit, Ui};

/// What the query field says when it is empty.
pub const QUERY_HINT: &str = "tag:Foo -message:noise level:warn age:5m is:crash";
/// The longest saved filter name the field accepts (the core checks too).
const NAME_LIMIT: usize = 40;
/// Characters of a bad token shown in the hint under the field.
const TOKEN_SHOWN: usize = 30;

/// The keys of the query language, for the Syntax help.
pub const SYNTAX_LINES: &[(&str, &str)] = &[
    (
        "word, -word",
        "text in the tag or message (- leaves lines out)",
    ),
    (
        "tag:x  message:x",
        "text in that part; add ~ for a regular expression: tag~:^Foo",
    ),
    ("level:warn", "that level and above (v d i w e f)"),
    (
        "age:5m",
        "lines at most that old by the newest line (s, m, h, d)",
    ),
    (
        "package:name",
        "lines of an app; package:mine is the app context",
    ),
    ("pid:123  tid:123", "one process or thread"),
    (
        "is:crash  is:anr",
        "crashes and ANRs, with their whole stack",
    ),
    (
        "is:stacktrace  is:marker",
        "stack lines; process markers and notes",
    ),
    (
        "\"two words\"",
        "quotes keep a value together: message:\"slow query\"",
    ),
];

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
            generation: if self.query.has_age() { newest_ms } else { 0 },
        }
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

/// What the bar remembers between frames.
#[derive(Debug, Default)]
pub struct BarState {
    /// The name being typed for "Save query".
    pub save_name: String,
    /// The Syntax help shows.
    pub syntax: bool,
    /// A saved filter whose deletion waits for a confirmation.
    pub confirm_delete: Option<String>,
}

impl LogcatView {
    /// Compiles the query again if its text or the app context changed.
    pub fn refresh_filter(&mut self) {
        self.active.refresh(self.context.as_deref());
    }

    /// Asks the core to save the current query as `name`. False (nothing
    /// sent) when the name or the query is empty.
    pub fn save_filter(&mut self, name: &str, out: &mut Vec<Command>) -> bool {
        let (name, query) = (name.trim(), self.active.filter.query_text.trim());
        if name.is_empty() || query.is_empty() {
            return false;
        }
        out.push(Command::SaveFilter(SavedFilter {
            name: name.to_owned(),
            query: query.to_owned(),
        }));
        true
    }

    pub fn delete_filter(&mut self, name: &str, out: &mut Vec<Command>) {
        out.push(Command::DeleteFilter(name.to_owned()));
    }

    /// Puts a saved filter's query into the field.
    pub fn apply_saved(&mut self, filter: &SavedFilter) {
        self.active.filter.query_text.clone_from(&filter.query);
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
        self.nav.selected = Some(row);
        self.nav.reveal = true;
        true
    }

    /// The bar: level and query on one row, the app, saved filters, Syntax and
    /// the crash buttons on the next, and a hint when part of the query can't
    /// be used.
    pub(super) fn query_bar(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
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
            ui.add(
                TextEdit::singleline(&mut self.active.filter.query_text)
                    .hint_text(QUERY_HINT)
                    .char_limit(MAX_QUERY_CHARS)
                    .desired_width(ui.available_width().max(120.0)),
            );
        });
        self.refresh_filter();
        if let Some(first) = self.active.errors().first() {
            let more = self.active.errors().len() - 1;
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
        ui.horizontal_wrapped(|ui| {
            self.app_picker(ui, id);
            self.saved_menu(ui, out);
            let any = self.buffer.jump_crash(usize::MAX, false).is_some();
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
        if self.bar.syntax {
            syntax_help(ui);
        }
    }

    /// The app picker: sets the `package:` token of the query.
    fn app_picker(&mut self, ui: &mut Ui, id: &str) {
        let packages = self.buffer.apps_seen();
        let mut current = package_token(&self.active.filter.query_text);
        ui.add_enabled_ui(!packages.is_empty() || current.is_some(), |ui| {
            if package_picker(ui, ("logcat-package", id), &packages, &mut current) {
                self.active.filter.query_text =
                    set_package_token(&self.active.filter.query_text, current.as_deref());
            }
        })
        .response
        .on_hover_text("Show one app's lines (adds package: to the query)")
        .on_disabled_hover_text("No app has written to the log yet");
    }

    fn saved_menu(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        ui.menu_button("Saved", |ui| {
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
            let ready = !self.bar.save_name.trim().is_empty()
                && !self.active.filter.query_text.trim().is_empty();
            if ui
                .add_enabled(ready, egui::Button::new("Save query"))
                .on_disabled_hover_text("Type a query and a name first")
                .clicked()
            {
                let name = std::mem::take(&mut self.bar.save_name);
                self.save_filter(&name, out);
                ui.close();
            }
            ui.separator();
            if ui.button("Syntax").clicked() {
                self.bar.syntax = !self.bar.syntax;
                ui.close();
            }
        })
        .response
        .on_hover_text("Saved queries, and the query syntax");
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

/// The short help: one line per key.
fn syntax_help(ui: &mut Ui) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.label(RichText::new("Query syntax").strong());
        muted(ui, "Words are separated by spaces and all must match.");
        for (key, what) in SYNTAX_LINES {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(*key).monospace());
                muted(ui, *what);
            });
        }
    });
}
