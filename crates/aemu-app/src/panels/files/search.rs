//! Search in files (plan decision 11, spec Part 2): the "Search in <name>"
//! window and the results panel below the Files list. The window searches a
//! folder (with its subfolders) or one file for plain text, a regex or hex
//! bytes in the chosen encodings, or for secrets with the shared rules (the
//! earlier secret search, as a preset). The search runs on the device's
//! `tar` stream in the core (`SearchFiles`); its matches arrive in batches
//! for one request number, and batches of any other request are dropped.
//!
//! Paths and excerpts come from the device: plain text only (bidi and
//! control characters escaped), never in a hover text, a notice or the log.
//! An excerpt whose line looks like a secret is hidden until "Show secret
//! text" (per window, never kept) is on, in the panel, Copy results and the
//! CSV alike. The last query is kept in the view state (`FilesSearchUi`),
//! where the core drops a pattern or filter that looks like a secret.

use crate::panels::Busy;
use crate::panels::highlights::SHOW_SECRET;
use crate::panels::lines::fixed_row;
use crate::panels::menu::small_note;
use crate::panels::viewer::{GoTo, OpenAs, next_request};
use crate::widgets::truncate;
use aemu_core::{
    Command, DEFAULT_ENCODINGS, FileMatch, FileSearchSpec, FilesSearchUi, MAX_HEX_HITS,
    MAX_SEARCH_DEPTH, SEARCH_KEY, SearchEncoding, SearchKind, SearchLimits, SearchStats,
    ToolCommand, keys, sanitize_line, sqlite::csv_text,
};
use egui::text::{LayoutJob, TextFormat};
use egui::{Button, Label, RichText, ScrollArea, TextEdit, TextStyle, Ui};

/// Said under the kinds when Secrets is chosen.
pub const SECRETS_NOTE: &str = "Secrets uses the shared rules";
/// Why Secrets can't search one file.
pub const SECRETS_FOLDER_ONLY: &str = "Secrets searches a folder: open this from a folder's menu.";
/// Why the depth field's text isn't taken.
pub const DEPTH_RANGE: &str = "Depth is 0 to 64 folder levels (empty: unlimited).";
/// Why the largest-file field's text isn't taken.
pub const LARGEST_RANGE: &str = "Largest file is 0 to 16 384 MiB.";
/// Shown instead of an excerpt that looks like a secret.
pub const REDACTED_EXCERPT: &str = "[hidden: looks like a secret]";
/// The stats line of a search the user stopped.
pub const STOPPED_BY_YOU: &str = "Search stopped";
/// Said under Hex bytes' encodings.
const HEX_BYTES_NOTE: &str = "Hex bytes match the file's bytes, not text in an encoding.";
/// Said after a row whose name can't be opened.
const NOT_OPENABLE: &str = " (this name can't be opened as shown)";
/// The largest-file field's ceiling, in MiB.
const MAX_LARGEST_MIB: u64 = 16 * 1024;
const MIB: u64 = 1024 * 1024;
/// Characters of a path shown in a row.
const PATH_LIMIT: usize = 120;
/// Characters of a pattern or filter field.
const FIELD_LIMIT: usize = 1024;

/// What the window searches for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    #[default]
    Text,
    Regex,
    Hex,
    /// The shared secret rules (`SearchSecrets`).
    Secrets,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Text, Kind::Regex, Kind::Hex, Kind::Secrets];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Text => "Plain text",
            Kind::Regex => "Regex",
            Kind::Hex => "Hex bytes",
            Kind::Secrets => "Secrets",
        }
    }

    /// The name kept in the view state.
    fn name(self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Regex => "regex",
            Kind::Hex => "hex",
            Kind::Secrets => "secrets",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Kind::Text => "Text to find",
            Kind::Regex => "Regular expression",
            Kind::Hex => "Bytes, e.g. de ad ?? ef",
            Kind::Secrets => "",
        }
    }
}

/// The encodings offered: the encoding, its label and its kept name.
pub const ENCODINGS: [(SearchEncoding, &str, &str); 4] = [
    (SearchEncoding::Utf8, "UTF-8", "utf8"),
    (SearchEncoding::Utf16Le, "UTF-16 LE", "utf16le"),
    (SearchEncoding::Utf16Be, "UTF-16 BE", "utf16be"),
    (SearchEncoding::Latin1, "Latin-1", "latin1"),
];

fn encoding_label(e: SearchEncoding) -> &'static str {
    ENCODINGS
        .iter()
        .find(|(x, _, _)| *x == e)
        .map_or("", |(_, label, _)| label)
}

/// The window's fields, as typed (the last query, kept in the view state).
/// `Debug` shows lengths only: a pattern may be anything.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchForm {
    pub pattern: String,
    pub kind: Kind,
    /// Match case.
    pub case: bool,
    pub whole_word: bool,
    /// In [`ENCODINGS`] order.
    pub encodings: Vec<SearchEncoding>,
    /// Name filters, separated by commas.
    pub include: String,
    pub exclude: String,
    /// Folder levels below the root; empty is unlimited.
    pub depth: String,
    /// Files larger than this many MiB are skipped.
    pub largest_mib: String,
    pub skip_binary: bool,
}

impl std::fmt::Debug for SearchForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchForm")
            .field("pattern_len", &self.pattern.len())
            .field("kind", &self.kind)
            .field("encodings", &self.encodings)
            .finish_non_exhaustive()
    }
}

impl Default for SearchForm {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            kind: Kind::Text,
            case: false,
            whole_word: false,
            encodings: DEFAULT_ENCODINGS.to_vec(),
            include: String::new(),
            exclude: String::new(),
            depth: String::new(),
            largest_mib: (SearchLimits::DEFAULT.largest_file / MIB).to_string(),
            skip_binary: false,
        }
    }
}

/// Name filters typed with commas between them.
fn globs(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(str::to_owned)
        .collect()
}

impl SearchForm {
    /// The kept query; what isn't known is left at its default.
    pub fn from_ui(s: &FilesSearchUi) -> Self {
        let d = Self::default();
        let encodings: Vec<SearchEncoding> = match &s.encodings {
            Some(names) => ENCODINGS
                .iter()
                .filter(|(_, _, name)| names.iter().any(|n| n == name))
                .map(|(e, _, _)| *e)
                .collect(),
            None => Vec::new(),
        };
        Self {
            pattern: s.pattern.clone().unwrap_or_default(),
            kind: Kind::ALL
                .into_iter()
                .find(|k| s.kind.as_deref() == Some(k.name()))
                .unwrap_or_default(),
            case: s.case.unwrap_or(d.case),
            whole_word: s.whole_word.unwrap_or(d.whole_word),
            encodings: if encodings.is_empty() {
                d.encodings
            } else {
                encodings
            },
            include: s.include.clone().unwrap_or_default(),
            exclude: s.exclude.clone().unwrap_or_default(),
            depth: s
                .max_depth
                .filter(|d| *d <= MAX_SEARCH_DEPTH)
                .map(|d| d.to_string())
                .unwrap_or_default(),
            largest_mib: s
                .largest_file
                .map(|b| b.div_ceil(MIB).min(MAX_LARGEST_MIB).to_string())
                .unwrap_or(d.largest_mib),
            skip_binary: s.skip_binary.unwrap_or(d.skip_binary),
        }
    }

    /// The query to keep (the core drops a pattern or filter that looks
    /// like a secret, on save and on load).
    pub fn to_ui(&self) -> FilesSearchUi {
        let opt = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        FilesSearchUi {
            pattern: opt(&self.pattern),
            kind: Some(self.kind.name().to_owned()),
            case: Some(self.case),
            whole_word: Some(self.whole_word),
            encodings: Some(
                ENCODINGS
                    .iter()
                    .filter(|(e, _, _)| self.encodings.contains(e))
                    .map(|(_, _, name)| (*name).to_owned())
                    .collect(),
            ),
            include: opt(&self.include),
            exclude: opt(&self.exclude),
            max_depth: self
                .depth
                .trim()
                .parse()
                .ok()
                .filter(|d| *d <= MAX_SEARCH_DEPTH),
            largest_file: self
                .largest_mib
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|m| *m <= MAX_LARGEST_MIB)
                .map(|m| m * MIB),
            skip_binary: Some(self.skip_binary),
        }
    }

    /// The search of `root` these fields ask for (not for Secrets), or why
    /// it can't run.
    pub fn spec(&self, root: &str) -> Result<FileSearchSpec, String> {
        let max_depth = match self.depth.trim() {
            "" => None,
            d => match d.parse::<u32>() {
                Ok(n) if n <= MAX_SEARCH_DEPTH => Some(n),
                _ => return Err(DEPTH_RANGE.to_owned()),
            },
        };
        let largest = match self.largest_mib.trim().parse::<u64>() {
            Ok(m) if m <= MAX_LARGEST_MIB => m * MIB,
            _ => return Err(LARGEST_RANGE.to_owned()),
        };
        let kind = match self.kind {
            Kind::Text | Kind::Secrets => SearchKind::Text,
            Kind::Regex => SearchKind::Regex,
            Kind::Hex => SearchKind::Hex,
        };
        let spec = FileSearchSpec {
            root: root.to_owned(),
            pattern: self.pattern.clone(),
            kind,
            case: self.case,
            whole_word: self.whole_word,
            encodings: ENCODINGS
                .iter()
                .map(|(e, _, _)| *e)
                .filter(|e| self.encodings.contains(e))
                .collect(),
            include: globs(&self.include),
            exclude: globs(&self.exclude),
            max_depth,
            skip_binary: self.skip_binary,
            limits: SearchLimits {
                largest_file: largest,
                ..SearchLimits::DEFAULT
            },
        };
        match spec.problem() {
            Some(why) => Err(why.to_owned()),
            None => Ok(spec),
        }
    }
}

/// The search window: what it searches and why the last Search didn't run.
#[derive(Clone)]
pub struct SearchWindow {
    /// The folder or file searched (a full device path).
    pub root: String,
    /// `root` is one file.
    pub file: bool,
    pub error: Option<String>,
}

/// The matches of one search (in memory only). No `Debug`: it holds
/// excerpts.
pub struct SearchResults {
    pub request: u64,
    pub root: String,
    pub matches: Vec<FileMatch>,
    pub stats: Option<SearchStats>,
    pub running: bool,
    stopped_by_user: bool,
    largest: u64,
    per_file: usize,
}

/// The Search in files state of a Files tab.
#[derive(Default)]
pub struct SearchView {
    pub form: SearchForm,
    pub window: Option<SearchWindow>,
    pub results: Option<SearchResults>,
    /// "Show secret text": per window, never kept.
    pub show_secret: bool,
}

impl std::fmt::Debug for SearchView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchView")
            .field("form", &self.form)
            .field("window", &self.window.as_ref().map(|w| w.root.len()))
            .field("results", &self.results.as_ref().map(|r| r.matches.len()))
            .field("show_secret", &self.show_secret)
            .finish()
    }
}

/// What a click in the results asks the tab to do.
pub enum ResultAction {
    /// Open a match's file at its line or offset.
    Hit(FileMatch),
    /// Open a recent file or a secret finding.
    Path(String),
}

/// The last part of `path` as plain text, for a title.
pub fn name_of(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    let name = trimmed.rsplit('/').next().unwrap_or_default();
    let name = if name.is_empty() { "/" } else { name };
    truncate(&sanitize_line(name, false), 60)
}

/// The view and place a match opens at: its line for text, its offset in
/// the hex view for bytes; `None` when its name can't be opened.
pub fn open_target(m: &FileMatch) -> Option<(OpenAs, GoTo)> {
    if !m.openable {
        return None;
    }
    Some(match m.line {
        Some(n) => (OpenAs::Auto, GoTo::Line(n)),
        None => (OpenAs::Hex, GoTo::Offset(m.offset)),
    })
}

/// A row's first line: path, offset in hex, line and encoding (a hex
/// search's row shows neither: it matched bytes).
pub fn row_label(m: &FileMatch) -> String {
    let path = truncate(&sanitize_line(&m.path, false), PATH_LIMIT);
    let mut text = match m.line {
        Some(n) => format!(
            "{path} · 0x{:x} · line {n} · {}",
            m.offset,
            encoding_label(m.encoding)
        ),
        None => format!("{path} · 0x{:x} · bytes", m.offset),
    };
    if !m.openable {
        text.push_str(NOT_OPENABLE);
    }
    text
}

/// The excerpt before, in and after the hit, each as plain text.
pub fn excerpt_parts(m: &FileMatch) -> (String, String, String) {
    let chars: Vec<char> = m.excerpt.chars().collect();
    let end = m.hit.end.min(chars.len());
    let start = m.hit.start.min(end);
    let part = |r: std::ops::Range<usize>| -> String {
        let text: String = chars.get(r).unwrap_or_default().iter().collect();
        sanitize_line(&text, false)
    };
    (part(0..start), part(start..end), part(end..chars.len()))
}

/// An excerpt as shown (and copied): hidden when it looks like a secret.
fn excerpt_text(m: &FileMatch, show_secret: bool) -> String {
    if m.secret && !show_secret {
        return REDACTED_EXCERPT.to_owned();
    }
    let (a, b, c) = excerpt_parts(m);
    format!("{a}{b}{c}")
}

/// A size limit in MiB when it is whole.
fn size_text(bytes: u64) -> String {
    if bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else {
        crate::model::format_bytes(bytes)
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// "Stopped at 2 000 matches" for a limit, "Stopped: <why>" otherwise
/// ("Search stopped" when the user stopped it).
fn stopped_text(why: &str) -> String {
    if why == aemu_core::SEARCH_STOPPED {
        return STOPPED_BY_YOU.to_owned();
    }
    let limit = why.starts_with(|c: char| c.is_ascii_digit())
        || why.ends_with("limit")
        || why.ends_with("read through");
    if limit {
        format!("Stopped at {why}")
    } else {
        format!("Stopped: {why}")
    }
}

impl SearchView {
    /// Opens the window on `root` (a folder, or one file).
    pub fn open(&mut self, root: String, file: bool) {
        self.window = Some(SearchWindow {
            root,
            file,
            error: None,
        });
    }

    /// Whether a search of this window runs.
    pub fn running(&self, busy: &Busy) -> bool {
        self.results.as_ref().is_some_and(|r| r.running) || busy.is(SEARCH_KEY)
    }

    /// Runs the window's search: false (with the reason in the window) when
    /// it can't run.
    pub fn start(&mut self, id: &str, out: &mut Vec<Command>) -> bool {
        let Some(w) = self.window.as_mut() else {
            return false;
        };
        let cmd = if self.form.kind == Kind::Secrets {
            if w.file {
                w.error = Some(SECRETS_FOLDER_ONLY.to_owned());
                return false;
            }
            ToolCommand::SearchSecrets {
                dir: w.root.clone(),
            }
        } else {
            let spec = match self.form.spec(&w.root) {
                Ok(spec) => spec,
                Err(why) => {
                    w.error = Some(why);
                    return false;
                }
            };
            let request = next_request();
            self.results = Some(SearchResults {
                request,
                root: w.root.clone(),
                matches: Vec::new(),
                stats: None,
                running: true,
                stopped_by_user: false,
                largest: spec.limits.largest_file,
                per_file: spec.limits.max_per_file,
            });
            ToolCommand::SearchFiles { spec, request }
        };
        w.error = None;
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd,
        });
        true
    }

    /// Stops the running search (and the secret search, if it runs).
    pub fn stop(&mut self, id: &str, busy: &Busy, out: &mut Vec<Command>) {
        let mut cancel = |key: String| {
            out.push(Command::Tool {
                id: id.to_owned(),
                cmd: ToolCommand::CancelAction(key),
            })
        };
        // Its own stop: the viewer's search keeps running.
        if let Some(r) = self.results.as_mut().filter(|r| r.running) {
            r.running = false;
            r.stopped_by_user = true;
            cancel(keys::search_files_for(r.request));
        }
        if busy.is(SEARCH_KEY) {
            cancel(SEARCH_KEY.to_owned());
        }
    }

    /// A batch of `SearchFiles` `request` (the last with `done`): taken only
    /// for the running search.
    pub fn update(&mut self, request: u64, matches: &[FileMatch], done: Option<&SearchStats>) {
        let Some(r) = self
            .results
            .as_mut()
            .filter(|r| r.running && r.request == request)
        else {
            return;
        };
        let room = MAX_HEX_HITS.saturating_sub(r.matches.len());
        r.matches.extend(matches.iter().take(room).cloned());
        if let Some(stats) = done {
            r.stats = Some(stats.clone());
            r.running = false;
        }
    }

    /// The lines under the results: counts, what was skipped and why the
    /// search stopped early.
    pub fn stats_lines(&self) -> Vec<String> {
        let Some(r) = &self.results else {
            return Vec::new();
        };
        let n = r.matches.len() as u64;
        let mut lines = vec![match (n, r.running) {
            (0, false) => "No matches".to_owned(),
            (n, false) => plural(n, "match", "matches"),
            (n, true) => format!("{} so far", plural(n, "match", "matches")),
        }];
        if r.stopped_by_user {
            lines.push(STOPPED_BY_YOU.to_owned());
        }
        let Some(s) = &r.stats else {
            return lines;
        };
        let mut line = format!(
            "{}, {} searched",
            plural(s.files, "file", "files"),
            crate::model::format_bytes(s.bytes)
        );
        let skipped = [
            (
                s.skipped_large,
                format!("larger than {}", size_text(r.largest)),
            ),
            (s.skipped_binary, "binary".to_owned()),
            (s.skipped_filtered, "name filter or depth".to_owned()),
            (s.skipped_special, "links and special files".to_owned()),
        ];
        let mut first = true;
        for (count, why) in skipped.iter().filter(|(c, _)| *c > 0) {
            line.push_str(if first { "; " } else { ", " });
            first = false;
            line.push_str(&format!("{count} skipped ({why})"));
        }
        lines.push(line);
        if let Some(why) = s.stopped {
            lines.push(stopped_text(why));
        }
        if s.files_capped > 0 {
            let per = r.per_file;
            lines.push(if s.files_capped == 1 {
                format!("1 file had more than {per} matches: its first {per} are listed")
            } else {
                format!(
                    "{} files had more than {per} matches: their first {per} are listed",
                    s.files_capped
                )
            });
        }
        if s.parts {
            lines.push("Searched in 4 MiB parts".to_owned());
        }
        if s.bytes_skipped > 0 {
            // Decision 11 as built: skipped files are read through against
            // their own allowance (SKIP_CEILING), not the bytes limit.
            lines.push(format!(
                "Skipped files were read through ({}); they don't count toward the bytes searched",
                crate::model::format_bytes(s.bytes_skipped)
            ));
        }
        lines
    }

    /// The results as text, one match per line (secret excerpts hidden
    /// unless shown).
    pub fn copy_text(&self) -> String {
        let Some(r) = &self.results else {
            return String::new();
        };
        let mut out = String::new();
        for m in &r.matches {
            out.push_str(&row_label(m));
            out.push_str(": ");
            out.push_str(&excerpt_text(m, self.show_secret));
            out.push('\n');
        }
        out
    }

    /// The results as CSV: `path,offset,line,encoding,excerpt`, every text
    /// cell guarded as the database export guards it (a leading `'` before
    /// a formula start, quoted when it holds a separator).
    pub fn csv(&self) -> String {
        let mut out = String::from("path,offset,line,encoding,excerpt\r\n");
        let Some(r) = &self.results else {
            return out;
        };
        for m in &r.matches {
            let cells = [
                csv_text(&sanitize_line(&m.path, false)),
                format!("0x{:x}", m.offset),
                m.line.map(|n| n.to_string()).unwrap_or_default(),
                csv_text(match m.line {
                    Some(_) => encoding_label(m.encoding),
                    None => "bytes",
                }),
                csv_text(&excerpt_text(m, self.show_secret)),
            ];
            out.push_str(&cells.join(","));
            out.push_str("\r\n");
        }
        out
    }

    /// "Show secret text" for the whole results panel (the matches and the
    /// secret search's findings): one switch, per window, never kept.
    pub fn show_secret_ui(&mut self, ui: &mut Ui) {
        if crate::widgets::switch(ui, self.show_secret, SHOW_SECRET, true).clicked() {
            self.show_secret = !self.show_secret;
        }
    }

    /// Save as CSV: the file goes to the exports folder.
    pub fn save_csv_command(&self) -> ToolCommand {
        ToolCommand::SaveText {
            stem: "search".into(),
            ext: "csv".into(),
            text: self.csv(),
        }
    }

    /// The search window, when open. `access` is `find_access`'s verdict
    /// for its root.
    pub fn window_ui(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        access: Result<(), &'static str>,
        busy: &Busy,
        out: &mut Vec<Command>,
    ) {
        let Some(w) = self.window.as_ref() else {
            return;
        };
        let title = format!("Search in {}", name_of(&w.root));
        let file = w.file;
        let error = w.error.clone();
        let mut open = true;
        let mut go = false;
        let mut stop = false;
        let running = self.running(busy);
        let f = &mut self.form;
        egui::Window::new(title)
            .id(egui::Id::unique(("file-search", id)))
            .open(&mut open)
            .default_width(420.0)
            .collapsible(false)
            .show(ctx, |ui| {
                let secrets = f.kind == Kind::Secrets;
                ui.horizontal_wrapped(|ui| {
                    for k in Kind::ALL {
                        ui.selectable_value(&mut f.kind, k, k.label());
                    }
                });
                if secrets {
                    small_note(ui, SECRETS_NOTE);
                    if file {
                        small_note(ui, SECRETS_FOLDER_ONLY);
                    }
                }
                ui.add_enabled_ui(!secrets, |ui| {
                    go |= form_ui(ui, id, f, file);
                });
                if let Err(why) = access {
                    small_note(ui, why);
                }
                if let Some(error) = &error {
                    let color = crate::theme::palette_of(ui).bad_text;
                    ui.add(Label::new(RichText::new(error).small().color(color)).wrap());
                }
                ui.horizontal(|ui| {
                    let can = access.is_ok() && !running;
                    if ui.add_enabled(can, Button::new("Search")).clicked() {
                        go = true;
                    }
                    if running {
                        ui.spinner();
                        stop = ui.button("Stop").clicked();
                    }
                });
                if running {
                    small_note(ui, "One search at a time: Stop this one to start another.");
                }
            });
        if go && access.is_ok() && !running {
            self.start(id, out);
        }
        if stop {
            self.stop(id, busy, out);
        }
        if !open {
            self.window = None;
        }
    }

    /// The file search's part of the results panel (nothing without
    /// results), its list at most `height` high.
    pub fn results_ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        height: f32,
        busy: &Busy,
        out: &mut Vec<Command>,
    ) -> Option<ResultAction> {
        let r = self.results.as_ref()?;
        let mut clear = false;
        let mut stop = false;
        let mut copy = false;
        let mut save = false;
        let any = !r.matches.is_empty();
        let top = ui.cursor().top();
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("Search in {}", name_of(&r.root)));
            if r.running {
                ui.spinner();
                stop = ui.small_button("Stop").clicked();
            }
            copy = ui
                .add_enabled(any, Button::new("Copy results").small())
                .clicked();
            save = ui
                .add_enabled(any, Button::new("Save as CSV").small())
                .clicked();
            clear = ui.small_button("Clear").clicked();
        });
        for line in self.stats_lines() {
            small_note(ui, &line);
        }
        let mut action = None;
        let row_height = hit_row_height(ui);
        let show = self.show_secret;
        let used = ui.cursor().top() - top;
        let left = (height - used).max(row_height * 2.0);
        ScrollArea::vertical()
            .id_salt(("file-search-results", id))
            .max_height(left)
            .auto_shrink([false, true])
            .show_rows(ui, row_height, r.matches.len(), |ui, range| {
                for m in r.matches.get(range).unwrap_or_default() {
                    let top_down = egui::Layout::top_down(egui::Align::Min);
                    if fixed_row(ui, row_height, top_down, |ui| hit_row(ui, m, show)) {
                        action = Some(ResultAction::Hit(m.clone()));
                    }
                }
            });
        if copy {
            ui.ctx().copy_text(self.copy_text());
        }
        if save {
            out.push(Command::Tool {
                id: id.to_owned(),
                cmd: self.save_csv_command(),
            });
        }
        if stop {
            self.stop(id, busy, out);
        }
        if clear {
            if self.results.as_ref().is_some_and(|r| r.running) {
                self.stop(id, busy, out);
            }
            self.results = None;
        }
        action
    }
}

/// The pattern, the case, word and encoding choices and the Options
/// section. True when Enter was pressed in the pattern field.
fn form_ui(ui: &mut Ui, id: &str, f: &mut SearchForm, file: bool) -> bool {
    let field = ui.add(
        TextEdit::singleline(&mut f.pattern)
            .char_limit(FIELD_LIMIT)
            .desired_width(f32::INFINITY)
            .hint_text(f.kind.hint()),
    );
    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    let hex = f.kind == Kind::Hex;
    ui.horizontal_wrapped(|ui| {
        ui.add_enabled(!hex, egui::Checkbox::new(&mut f.case, "Case"));
        ui.add_enabled(!hex, egui::Checkbox::new(&mut f.whole_word, "Whole word"));
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("Encodings");
        for (e, label, _) in ENCODINGS {
            let mut on = f.encodings.contains(&e);
            if ui
                .add_enabled(!hex, egui::Checkbox::new(&mut on, label))
                .changed()
            {
                f.encodings.retain(|x| *x != e);
                if on {
                    f.encodings.push(e);
                }
            }
        }
    });
    if hex {
        small_note(ui, HEX_BYTES_NOTE);
    }
    egui::CollapsingHeader::new("Options")
        .id_salt(("file-search-options", id))
        .default_open(false)
        .show(ui, |ui| options_ui(ui, f, file));
    enter
}

/// The Options section: name filters, depth, largest file, binary files.
fn options_ui(ui: &mut Ui, f: &mut SearchForm, file: bool) {
    if file {
        small_note(
            ui,
            "One file is searched: the name filters and the depth don't apply.",
        );
    }
    egui::Grid::new("file-search-options-grid")
        .num_columns(2)
        .show(ui, |ui| {
            ui.label("Include");
            ui.add(
                TextEdit::singleline(&mut f.include)
                    .char_limit(FIELD_LIMIT)
                    .hint_text("*.xml, *.json"),
            );
            ui.end_row();
            ui.label("Exclude");
            ui.add(
                TextEdit::singleline(&mut f.exclude)
                    .char_limit(FIELD_LIMIT)
                    .hint_text("*.so"),
            );
            ui.end_row();
            ui.label("Depth");
            ui.add(
                TextEdit::singleline(&mut f.depth)
                    .char_limit(3)
                    .desired_width(60.0)
                    .hint_text("unlimited"),
            );
            ui.end_row();
            ui.label("Largest file (MiB)");
            ui.add(
                TextEdit::singleline(&mut f.largest_mib)
                    .char_limit(5)
                    .desired_width(60.0),
            );
            ui.end_row();
        });
    small_note(
        ui,
        "Names with * and ?, separated by commas; a leading ! excludes. Depth: empty searches every level (up to 64).",
    );
    ui.checkbox(&mut f.skip_binary, "Skip binary files");
    small_note(ui, "A file with a zero byte in its first 8 KiB is binary.");
}

/// The height of a match's row: the label, then the excerpt in small text.
fn hit_row_height(ui: &Ui) -> f32 {
    let s = ui.spacing();
    s.interact_size.y + s.item_spacing.y + ui.text_style_height(&TextStyle::Small)
}

/// One match: its label (a button that opens it) and the excerpt with the
/// hit marked (a background and an underline). True when it was clicked.
fn hit_row(ui: &mut Ui, m: &FileMatch, show_secret: bool) -> bool {
    let row = ui.add_enabled(
        m.openable,
        Button::new(row_label(m)).frame(false).truncate(),
    );
    if m.secret && !show_secret {
        ui.add(Label::new(RichText::new(REDACTED_EXCERPT).monospace().small()).truncate());
    } else {
        let (a, b, c) = excerpt_parts(m);
        let size = ui.text_style_height(&TextStyle::Small);
        let font = egui::FontId::monospace(size);
        let color = ui.visuals().text_color();
        let plain = TextFormat::simple(font.clone(), color);
        let marked = TextFormat {
            background: ui.visuals().selection.bg_fill,
            underline: egui::Stroke::new(1.0, color),
            ..TextFormat::simple(font, color)
        };
        let mut job = LayoutJob::default();
        job.append(&a, 0.0, plain.clone());
        job.append(&b, 0.0, marked);
        job.append(&c, 0.0, plain);
        ui.add(Label::new(job).truncate());
    }
    m.openable && row.clicked()
}

#[cfg(test)]
mod tests {
    use super::super::FilesView;
    use super::super::tests::{click_text, mixed_view, settled, texts_of};
    use super::*;
    use crate::panels::Busy;
    use crate::panels::viewer::{GoTo, OpenAs};
    use aemu_core::{
        Command, DeviceKind, FileMatch, FilesSearchUi, FilesUi, SEARCH_KEY, SearchEncoding,
        SearchKind, SearchLimits, SearchStats, ToolCommand, keys,
    };

    const MIB: u64 = 1024 * 1024;

    fn tools(out: &[Command]) -> Vec<&ToolCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool { cmd, .. } => Some(cmd),
                _ => None,
            })
            .collect()
    }

    fn hit(path: &str, offset: u64, line: Option<u32>, excerpt: &str, secret: bool) -> FileMatch {
        let at = excerpt.find("needle").unwrap_or(0);
        let start = excerpt[..at].chars().count();
        FileMatch {
            path: path.into(),
            openable: true,
            offset,
            line,
            encoding: if line.is_some() {
                SearchEncoding::Utf8
            } else {
                SearchEncoding::Latin1
            },
            excerpt: excerpt.into(),
            hit: start..start + 6,
            secret,
        }
    }

    /// The request the last `SearchFiles` in `out` carries.
    fn request_of(out: &[Command]) -> u64 {
        tools(out)
            .into_iter()
            .rev()
            .find_map(|c| match c {
                ToolCommand::SearchFiles { request, .. } => Some(*request),
                _ => None,
            })
            .expect("a SearchFiles")
    }

    /// A search of `/sdcard` for `pattern` started; its commands.
    fn started(v: &mut SearchView, pattern: &str) -> Vec<Command> {
        v.open("/sdcard".into(), false);
        v.form.pattern = pattern.into();
        let mut out = vec![];
        assert!(
            v.start("d", &mut out),
            "{:?}",
            v.window.as_ref().map(|w| &w.error)
        );
        out
    }

    /// Draws the search windows of `v` once with `events`; the commands and
    /// the texts drawn.
    fn window_pass(
        ctx: &egui::Context,
        v: &mut FilesView,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Vec<String>) {
        let mut out = vec![];
        let busy = Busy::default();
        if events.is_empty() {
            // A window shows from its second pass (the first sizes it).
            let mut first = ctx.run_ui(egui::RawInput::default(), |ui| {
                v.search_windows(ui.ctx(), "d", DeviceKind::Research, &busy, &mut out)
            });
            first.textures_delta.clear();
        }
        let mut output = ctx.run_ui(
            crate::panels::table::testing::input((900.0, 700.0), events),
            |ui| v.search_windows(ui.ctx(), "d", DeviceKind::Research, &busy, &mut out),
        );
        output.textures_delta.clear();
        let mut texts = vec![];
        fn walk(shape: &egui::Shape, texts: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(t) => texts.push(t.galley.text().to_owned()),
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                _ => {}
            }
        }
        for s in &output.shapes {
            walk(&s.shape, &mut texts);
        }
        (out, texts)
    }

    #[test]
    fn search_window_restores_last_query() {
        let saved = FilesSearchUi {
            pattern: Some("needle".into()),
            kind: Some("regex".into()),
            case: Some(true),
            whole_word: Some(true),
            encodings: Some(vec![
                "utf8".into(),
                "utf16be".into(),
                "latin1".into(),
                "bogus".into(),
            ]),
            include: Some("*.xml, *.json".into()),
            exclude: Some("*.so".into()),
            max_depth: Some(3),
            largest_file: Some(4 * MIB),
            skip_binary: Some(true),
        };
        let mut v = FilesView::default();
        v.restore_ui(&FilesUi {
            search: Some(saved),
            ..FilesUi::default()
        });
        v.search.open("/sdcard/Download".into(), false);
        let f = &v.search.form;
        assert_eq!(f.pattern, "needle");
        assert_eq!(f.kind, Kind::Regex);
        assert!(f.case && f.whole_word && f.skip_binary);
        assert_eq!(
            f.encodings,
            [
                SearchEncoding::Utf8,
                SearchEncoding::Utf16Be,
                SearchEncoding::Latin1
            ]
        );
        assert_eq!(f.include, "*.xml, *.json");
        assert_eq!(f.exclude, "*.so");
        assert_eq!(f.depth, "3");
        assert_eq!(f.largest_mib, "4");
        // Kept the same way it came (the unknown encoding dropped).
        let back = v.ui_state().search.expect("kept");
        assert_eq!(back.kind.as_deref(), Some("regex"));
        assert_eq!(
            back.encodings,
            Some(vec!["utf8".into(), "utf16be".into(), "latin1".into()])
        );
        assert_eq!(back.largest_file, Some(4 * MIB));
        assert_eq!(back.max_depth, Some(3));
        // The secret search is kept by name too; an unknown kind is Plain text.
        v.search.form.kind = Kind::Secrets;
        assert_eq!(
            v.ui_state().search.and_then(|s| s.kind).as_deref(),
            Some("secrets")
        );
        let odd = FilesSearchUi {
            kind: Some("sorcery".into()),
            ..FilesSearchUi::default()
        };
        assert_eq!(SearchForm::from_ui(&odd).kind, Kind::Text);
        assert_eq!(SearchForm::from_ui(&odd), SearchForm::default());
        // The window is titled after its folder.
        let ctx = egui::Context::default();
        let (_, texts) = window_pass(&ctx, &mut v, vec![]);
        assert!(texts.iter().any(|t| t == "Search in Download"), "{texts:?}");
    }

    #[test]
    fn secrets_preset_sends_search_secrets() {
        let mut v = SearchView::default();
        v.open("/sdcard/Download".into(), false);
        v.form.kind = Kind::Secrets;
        let mut out = vec![];
        assert!(v.start("d", &mut out));
        assert!(
            matches!(&tools(&out)[..], [ToolCommand::SearchSecrets { dir }] if dir == "/sdcard/Download"),
            "{out:?}"
        );
        // The other fields are off, with the reason as text.
        let mut f = FilesView {
            search: v,
            ..FilesView::default()
        };
        let ctx = egui::Context::default();
        let (_, texts) = window_pass(&ctx, &mut f, vec![]);
        assert!(texts.iter().any(|t| t == SECRETS_NOTE), "{texts:?}");
        // A file can't be searched for secrets (they search a folder).
        let mut one = SearchView::default();
        one.open("/sdcard/a.txt".into(), true);
        one.form.kind = Kind::Secrets;
        let mut out = vec![];
        assert!(!one.start("d", &mut out));
        assert!(out.is_empty());
        assert_eq!(
            one.window.as_ref().and_then(|w| w.error.as_deref()),
            Some(SECRETS_FOLDER_ONLY)
        );
    }

    #[test]
    fn plain_search_sends_spec_with_defaults() {
        let mut v = SearchView::default();
        let out = started(&mut v, "needle");
        let [ToolCommand::SearchFiles { spec, request }] = &tools(&out)[..] else {
            panic!("{out:?}");
        };
        assert_eq!(spec.root, "/sdcard");
        assert_eq!(spec.pattern, "needle");
        assert_eq!(spec.kind, SearchKind::Text);
        assert!(!spec.case && !spec.whole_word && !spec.skip_binary);
        assert_eq!(
            spec.encodings,
            [SearchEncoding::Utf8, SearchEncoding::Utf16Le]
        );
        assert!(spec.include.is_empty() && spec.exclude.is_empty());
        assert_eq!(spec.max_depth, None);
        assert_eq!(spec.limits, SearchLimits::DEFAULT);
        let r = v.results.as_ref().expect("results");
        assert_eq!(r.request, *request);
        assert!(r.running && r.matches.is_empty());
        // The filters, the depth and the largest file as typed.
        v.form.include = " *.xml , *.json,,".into();
        v.form.exclude = "*.so".into();
        v.form.depth = "2".into();
        v.form.largest_mib = "1".into();
        let spec = v.form.spec("/sdcard").expect("a spec");
        assert_eq!(spec.include, ["*.xml", "*.json"]);
        assert_eq!(spec.exclude, ["*.so"]);
        assert_eq!(spec.max_depth, Some(2));
        assert_eq!(spec.limits.largest_file, MIB);
        // A second search has a new request number.
        let again = started(&mut v, "other");
        assert_ne!(request_of(&again), *request);
    }

    #[test]
    fn bad_regex_and_bad_hex_show_reason() {
        let mut v = SearchView::default();
        v.open("/sdcard".into(), false);
        let error = |v: &SearchView| v.window.as_ref().and_then(|w| w.error.clone());
        for (kind, pattern, why) in [
            (Kind::Regex, "(", "This pattern isn't a valid regex"),
            (
                Kind::Hex,
                "zz",
                "A hex pattern is pairs of hex digits or ??",
            ),
            (Kind::Text, "", "Type something to search for"),
        ] {
            v.form.kind = kind;
            v.form.pattern = pattern.into();
            let mut out = vec![];
            assert!(!v.start("d", &mut out), "{pattern:?}");
            assert!(out.is_empty(), "{out:?}");
            assert_eq!(error(&v).as_deref(), Some(why), "{pattern:?}");
        }
        v.form.kind = Kind::Text;
        v.form.pattern = "x".into();
        v.form.depth = "65".into();
        assert!(!v.start("d", &mut vec![]));
        assert_eq!(error(&v).as_deref(), Some(DEPTH_RANGE));
        v.form.depth = String::new();
        v.form.largest_mib = "lots".into();
        assert!(!v.start("d", &mut vec![]));
        assert_eq!(error(&v).as_deref(), Some(LARGEST_RANGE));
        // Shown in the window as small text.
        let mut f = FilesView {
            search: v,
            ..FilesView::default()
        };
        let ctx = egui::Context::default();
        let (_, texts) = window_pass(&ctx, &mut f, vec![]);
        assert!(texts.iter().any(|t| t == LARGEST_RANGE), "{texts:?}");
        // A good one clears the reason.
        f.search.form.largest_mib = "16".into();
        assert!(f.search.start("d", &mut vec![]));
        assert_eq!(error(&f.search), None);
    }

    #[test]
    fn results_arrive_in_batches_and_stats_show() {
        let mut v = SearchView::default();
        let out = started(&mut v, "needle");
        let request = request_of(&out);
        let a = hit("/sdcard/a.txt", 4, Some(1), "a needle", false);
        let b = hit("/sdcard/b.txt", 0x20, Some(3), "b needle", false);
        v.update(request, std::slice::from_ref(&a), None);
        // Another request's batch (the viewer's, an older search) is dropped.
        v.update(request + 1000, &[b.clone(), b.clone()], None);
        assert_eq!(v.results.as_ref().map(|r| r.matches.len()), Some(1));
        let stats = SearchStats {
            files: 2,
            bytes: 3 * MIB,
            bytes_skipped: 20 * MIB,
            skipped_large: 1,
            parts: true,
            stopped: Some("2 000 matches"),
            ..SearchStats::default()
        };
        v.update(request, std::slice::from_ref(&b), Some(&stats));
        let r = v.results.as_ref().expect("results");
        assert_eq!(r.matches, [a, b]);
        assert!(!r.running);
        let lines = v.stats_lines();
        assert_eq!(
            lines,
            [
                "2 matches",
                "2 files, 3.0 MB searched; 1 skipped (larger than 16 MiB)",
                "Stopped at 2 000 matches",
                "Searched in 4 MiB parts",
                "Skipped files were read through (20.0 MB); they don't count toward the bytes searched",
            ]
        );
        // A late batch after the end is dropped too.
        let late = hit("/sdcard/c.txt", 0, Some(1), "needle", false);
        v.update(request, &[late], None);
        assert_eq!(v.results.as_ref().map(|r| r.matches.len()), Some(2));
        // Other reasons, and the per-file cap.
        let stats = SearchStats {
            files: 1,
            bytes: 10,
            files_capped: 2,
            skipped_binary: 3,
            stopped: Some("the stream ended early"),
            ..SearchStats::default()
        };
        let request = request_of(&started(&mut v, "needle"));
        v.update(request, &[], Some(&stats));
        let lines = v.stats_lines();
        assert!(lines.contains(&"No matches".to_owned()), "{lines:?}");
        assert!(
            lines.contains(&"1 file, 10 B searched; 3 skipped (binary)".to_owned()),
            "{lines:?}"
        );
        assert!(
            lines.contains(&"Stopped: the stream ended early".to_owned()),
            "{lines:?}"
        );
        assert!(
            lines.contains(
                &"2 files had more than 50 matches: their first 50 are listed".to_owned()
            ),
            "{lines:?}"
        );
    }

    #[test]
    fn secret_excerpt_redacted_until_show() {
        let mut v = mixed_view();
        let out = started(&mut v.search, "needle");
        let request = request_of(&out);
        let secret = "password=needle-hunter2-hunter2";
        v.search.update(
            request,
            &[hit("/sdcard/a.log", 0, Some(2), secret, true)],
            Some(&SearchStats::default()),
        );
        let ctx = settled(&mut v);
        let drawn = |ctx: &egui::Context, v: &mut FilesView| -> String {
            texts_of(ctx, v)
                .into_iter()
                .map(|(t, _)| t)
                .collect::<Vec<_>>()
                .join("\n")
        };
        let all = drawn(&ctx, &mut v);
        assert!(!all.contains("hunter2"), "{all}");
        assert!(all.contains(REDACTED_EXCERPT), "{all}");
        assert!(!v.search.copy_text().contains("hunter2"));
        click_text(&ctx, &mut v, SHOW_SECRET);
        assert!(v.search.show_secret);
        let all = drawn(&ctx, &mut v);
        assert!(all.contains("hunter2"), "{all}");
        assert!(v.search.copy_text().contains("hunter2"));
        // Never kept: a window opened from the kept state starts hidden.
        let mut again = FilesView::default();
        again.restore_ui(&v.ui_state());
        assert!(!again.search.show_secret);
        // Bidi and control characters in a name or an excerpt are escaped.
        let (before, mark, after) =
            excerpt_parts(&hit("/x", 0, Some(1), "\u{202e}a\u{1b}needle\u{7}", false));
        assert_eq!(before, "a\u{241b}");
        assert_eq!(mark, "needle");
        assert_eq!(after, "\u{2407}");
    }

    #[test]
    fn result_row_opens_viewer_at_line() {
        let mut v = mixed_view();
        let request = request_of(&started(&mut v.search, "needle"));
        v.search.update(
            request,
            &[hit(
                "/sdcard/Notes/a.txt",
                0x40,
                Some(12),
                "a needle",
                false,
            )],
            Some(&SearchStats::default()),
        );
        let ctx = settled(&mut v);
        let label = row_label(&v.search.results.as_ref().unwrap().matches[0]);
        let (out, _) = click_text(&ctx, &mut v, &label);
        let viewer = v.viewer.as_ref().expect("the viewer opens");
        assert_eq!(viewer.path(), "/sdcard/Notes/a.txt");
        assert_eq!(viewer.goto(), Some(GoTo::Line(12)));
        assert_eq!(viewer.opened_as(), OpenAs::Auto);
        assert!(
            tools(&out).iter().any(
                |c| matches!(c, ToolCommand::ReadFile { path } if path == "/sdcard/Notes/a.txt")
            ),
            "{out:?}"
        );
        // A row whose name can't be opened has no target.
        let mut odd = hit("/sdcard/\u{1b}", 0, Some(1), "needle", false);
        odd.openable = false;
        assert_eq!(open_target(&odd), None);
    }

    #[test]
    fn hex_result_opens_hex_at_offset() {
        let m = hit("/sdcard/blob.bin", 0x1234, None, "..needle..", false);
        assert_eq!(open_target(&m), Some((OpenAs::Hex, GoTo::Offset(0x1234))));
        let mut v = mixed_view();
        let mut out = vec![];
        v.open_hit("d", &m, &mut out);
        let viewer = v.viewer.as_ref().expect("the viewer opens");
        assert_eq!(viewer.path(), "/sdcard/blob.bin");
        assert_eq!(viewer.goto(), Some(GoTo::Offset(0x1234)));
        assert_eq!(viewer.opened_as(), OpenAs::Hex);
        // Hex rows hide the encoding (bytes, not text) and show the offset in hex.
        let label = row_label(&m);
        assert!(label.contains("0x1234"), "{label}");
        assert!(!label.contains("Latin-1"), "{label}");
        let text = hit("/sdcard/a.txt", 255, Some(4), "needle", false);
        let label = row_label(&text);
        assert!(
            label.contains("0xff") && label.contains("line 4") && label.contains("UTF-8"),
            "{label}"
        );
    }

    #[test]
    fn csv_redacts_by_default() {
        let mut v = SearchView::default();
        let request = request_of(&started(&mut v, "needle"));
        v.update(
            request,
            &[
                hit("/sdcard/a.txt", 16, Some(2), "token=needle-hunter2", true),
                hit("/sdcard/=cmd.txt", 0, Some(1), "-needle, \"x\"", false),
            ],
            Some(&SearchStats::default()),
        );
        let csv = v.csv();
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(lines[0], "path,offset,line,encoding,excerpt");
        assert_eq!(
            lines[1],
            format!("/sdcard/a.txt,0x10,2,UTF-8,{REDACTED_EXCERPT}")
        );
        // A formula start gets a ', quotes and commas are quoted.
        assert_eq!(
            lines[2],
            "/sdcard/=cmd.txt,0x0,1,UTF-8,\"'-needle, \"\"x\"\"\""
        );
        assert!(!csv.contains("hunter2"));
        match v.save_csv_command() {
            ToolCommand::SaveText { ext, text, .. } => {
                assert_eq!(ext, "csv");
                assert_eq!(text, csv);
            }
            other => panic!("{other:?}"),
        }
        v.show_secret = true;
        assert!(v.csv().contains("token=needle-hunter2"));
    }

    #[test]
    fn stop_sends_cancel_action() {
        let mut v = SearchView::default();
        let request = request_of(&started(&mut v, "needle"));
        let mut out = vec![];
        v.stop("d", &Busy::default(), &mut out);
        assert!(
            matches!(&tools(&out)[..], [ToolCommand::CancelAction(k)] if *k == keys::search_files_for(request)),
            "{out:?}"
        );
        assert!(!v.results.as_ref().unwrap().running);
        assert!(v.stats_lines().contains(&STOPPED_BY_YOU.to_owned()));
        // Nothing more is taken from it.
        v.update(request, &[hit("/a", 0, Some(1), "needle", false)], None);
        assert!(v.results.as_ref().unwrap().matches.is_empty());
        // The secret search has its own stop.
        let mut busy = Busy::default();
        busy.start(SEARCH_KEY.to_owned());
        let mut out = vec![];
        v.stop("d", &busy, &mut out);
        assert!(
            matches!(&tools(&out)[..], [ToolCommand::CancelAction(k)] if k == SEARCH_KEY),
            "{out:?}"
        );
    }

    /// The Secrets preset's findings follow the same switch: hidden until
    /// "Show secret text", which shows with them alone too.
    #[test]
    fn secret_findings_follow_show_secret_text() {
        let mut v = mixed_view();
        v.find.set_secrets(
            "/sdcard".into(),
            vec![aemu_core::SecretFinding {
                path: "/sdcard/a.log".into(),
                openable: true,
                line: 3,
                rule: aemu_core::LIKELY_RULE,
                excerpt: "password=hunter2-hunter2".into(),
            }],
            false,
        );
        let ctx = settled(&mut v);
        let drawn = |ctx: &egui::Context, v: &mut FilesView| -> String {
            texts_of(ctx, v)
                .into_iter()
                .map(|(t, _)| t)
                .collect::<Vec<_>>()
                .join("\n")
        };
        let all = drawn(&ctx, &mut v);
        assert!(!all.contains("hunter2"), "{all}");
        assert!(all.contains(REDACTED_EXCERPT), "{all}");
        click_text(&ctx, &mut v, SHOW_SECRET);
        assert!(v.search.show_secret);
        let all = drawn(&ctx, &mut v);
        assert!(all.contains("hunter2"), "{all}");
        // Never kept.
        let mut again = FilesView::default();
        again.restore_ui(&v.ui_state());
        assert!(!again.search.show_secret);
    }

    #[test]
    fn search_in_this_file_scopes_to_file() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // b.txt is row 4 (".." comes first).
        v.nav.click(4, egui::Modifiers::NONE);
        v.open_row_menu(4, egui::pos2(100.0, 100.0));
        super::super::tests::pass(&ctx, &mut v, vec![]);
        click_text(&ctx, &mut v, "Search in this file…");
        let w = v.search.window.as_ref().expect("the window opens");
        assert_eq!(w.root, "/sdcard/b.txt");
        assert!(w.file);
        v.search.form.pattern = "needle".into();
        let mut out = vec![];
        assert!(v.search.start("d", &mut out));
        let [ToolCommand::SearchFiles { spec, .. }] = &tools(&out)[..] else {
            panic!("{out:?}");
        };
        assert_eq!(spec.root, "/sdcard/b.txt");
        let (_, texts) = window_pass(&ctx, &mut v, vec![]);
        assert!(texts.iter().any(|t| t == "Search in b.txt"), "{texts:?}");
        // And the folder menu's item opens it on the folder.
        click_text(&ctx, &mut v, "⋯");
        click_text(&ctx, &mut v, "Search in this folder…");
        let w = v.search.window.as_ref().expect("the window opens");
        assert_eq!((w.root.as_str(), w.file), ("/sdcard", false));
    }
}
