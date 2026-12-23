//! The workbench's text views of the APK: the Manifest tab (the decoded
//! XML with find), the Resources tab (a paged table) and the Strings tab
//! (decision 14's search: kinds, modes, "Find likely secrets", hits with
//! their match and secret ranges drawn, Find uses and Open).
//!
//! Everything here comes out of the APK and is drawn as plain text through
//! `clean` (a hit's snippet is already plain from the core, so its ranges
//! stay exact); nothing is hover-only. `Debug` shows lengths only.

use super::nav::Place;
use super::xrefs::{COPY_ALL, COPY_ALL_ROWS};
use super::{Ask, StepReasons, step_buttons};
use crate::panels::app_report::clean;
use crate::panels::menu::small_note;
use crate::theme::{Palette, palette_of};
use aemu_core::{
    CodeHit, CodeKind, CodeQuery, CodeResults, CodeSearch, MAX_CODE_HITS, MAX_PATTERN_BYTES,
    MAX_RESOURCE_ROWS, ResourceRow, SearchKinds, WorkbenchCommand, WorkbenchId, WorkbenchUpdate,
    XrefTarget,
};
use egui::text::{LayoutJob, TextFormat};
use egui::{Button, Color32, FontId, Grid, Label, RichText, ScrollArea, TextEdit, Ui};
use std::fmt;
use std::ops::Range;

/// Characters of a manifest line shown.
const LINE_LIMIT: usize = 2_000;
/// Most manifest lines kept.
const MAX_LINES: usize = 50_000;
/// Resource values per page.
const RES_PAGE: usize = 200;
/// Characters of a resource value or name shown.
const VALUE_LIMIT: usize = 400;
/// Characters of a place or note shown.
const NOTE_LIMIT: usize = 400;

const NO_TEXT: &str = "Type something to search for";
const TOO_LONG: &str = "At most 1 KiB of search text";
const NO_KIND: &str = "Choose at least one kind to search";
const NAME_CUT: &str = "The name is cut here; search for the class itself";
const NOT_DEFINED: &str = "This app only refers to it, so there is no code to open";
const KEY_TOO_LONG: &str = "Too long to look up";
/// Said when Back or Forward restored a search text whose results are gone.
pub const SEARCH_AGAIN: &str = "Search again to see these results.";
const RES_PAGES: StepReasons = StepReasons {
    back: "Previous",
    forward: "Next",
    no_back: "First page",
    no_forward: "Last page",
    neither: "All values are on this page",
};

/// The manifest's lines, plain (`clean`), and whether some were left out.
pub fn manifest_lines(text: &str) -> (Vec<String>, bool) {
    let mut lines: Vec<String> = Vec::new();
    let mut cut = false;
    for line in text.lines() {
        if lines.len() == MAX_LINES {
            cut = true;
            break;
        }
        lines.push(clean(line, LINE_LIMIT));
    }
    (lines, cut)
}

/// The decoded manifest.
#[derive(Default)]
pub struct ManifestView {
    pub(super) ask: Ask,
    lines: Option<Vec<String>>,
    cut: bool,
    find: String,
    /// The find text and the lines it matches.
    found: Option<(String, Vec<usize>)>,
}

impl fmt::Debug for ManifestView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ManifestView({:?} lines, cut: {}, find: {} bytes)",
            self.lines.as_ref().map(Vec::len),
            self.cut,
            self.find.len()
        )
    }
}

impl ManifestView {
    /// Asks for the manifest the first time the tab shows.
    pub fn ensure(&mut self, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        if self.lines.is_none() && self.ask.idle() {
            let request = self.ask.begin();
            out.push(WorkbenchCommand::Manifest { id, request });
        }
    }

    pub fn answer(&mut self, request: u64, update: WorkbenchUpdate) -> Result<(), WorkbenchUpdate> {
        if let Some(WorkbenchUpdate::Manifest(text, cut)) = self.ask.take(request, update)? {
            let (lines, more) = manifest_lines(&text);
            self.lines = Some(lines);
            self.cut = cut || more;
            self.found = None;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn lines(&self) -> &[String] {
        self.lines.as_deref().unwrap_or(&[])
    }

    pub fn ui(&mut self, ui: &mut Ui, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        self.ensure(id, out);
        self.ask.status_ui(ui, "Reading the manifest…");
        if self.ask.failed.is_some() && ui.button("Retry").clicked() {
            self.ask.clear();
        }
        let Some(lines) = &self.lines else {
            return;
        };
        if self.cut {
            small_note(
                ui,
                "The manifest was cut: only its first part is shown here.",
            );
        }
        ui.horizontal(|ui| {
            ui.label("Find");
            ui.add(TextEdit::singleline(&mut self.find).desired_width(240.0));
        });
        let needle = self.find.to_lowercase();
        let shown: Vec<usize> = if needle.is_empty() {
            (0..lines.len()).collect()
        } else {
            let stale = self.found.as_ref().is_none_or(|(f, _)| *f != needle);
            if stale {
                let hits = lines
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| l.to_lowercase().contains(&needle))
                    .map(|(i, _)| i)
                    .collect();
                self.found = Some((needle.clone(), hits));
            }
            let hits = self
                .found
                .as_ref()
                .map_or_else(Vec::new, |(_, h)| h.clone());
            small_note(ui, &format!("{} matching lines", hits.len()));
            hits
        };
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
        ScrollArea::both()
            .id_salt("wb-manifest")
            .auto_shrink([false, false])
            .show_rows(ui, row_h, shown.len(), |ui, range| {
                for i in range {
                    if let Some(line) = shown.get(i).and_then(|n| lines.get(*n)) {
                        ui.add(Label::new(RichText::new(line).monospace()).extend());
                    }
                }
            });
    }
}

/// The resource table.
#[derive(Default)]
pub struct ResourcesView {
    pub(super) ask: Ask,
    /// The first row of the page shown, and of the page asked for.
    from: usize,
    asked_from: usize,
    rows: Vec<ResourceRow>,
    total: usize,
    notes: Vec<String>,
    cut: bool,
    loaded: bool,
}

impl fmt::Debug for ResourcesView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ResourcesView({} rows from {} of {}, {} notes, cut: {})",
            self.rows.len(),
            self.from,
            self.total,
            self.notes.len(),
            self.cut
        )
    }
}

impl ResourcesView {
    fn ask_page(&mut self, from: usize, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        let request = self.ask.begin();
        self.asked_from = from;
        out.push(WorkbenchCommand::Resources {
            id,
            from,
            n: RES_PAGE,
            request,
        });
    }

    /// Asks for the first page the first time the tab shows.
    pub fn ensure(&mut self, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        if !self.loaded && self.ask.idle() {
            self.ask_page(0, id, out);
        }
    }

    pub fn answer(&mut self, request: u64, update: WorkbenchUpdate) -> Result<(), WorkbenchUpdate> {
        if let Some(WorkbenchUpdate::Resources {
            rows,
            total,
            notes,
            cut,
        }) = self.ask.take(request, update)?
        {
            self.rows = rows;
            self.total = total;
            self.notes = notes;
            self.cut = cut;
            self.from = self.asked_from;
            self.loaded = true;
        }
        Ok(())
    }

    pub fn ui(&mut self, ui: &mut Ui, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        self.ensure(id, out);
        self.ask.status_ui(ui, "Reading the resources…");
        if self.ask.failed.is_some() && ui.button("Retry").clicked() {
            self.ask.clear();
        }
        if !self.loaded {
            return;
        }
        for note in &self.notes {
            small_note(ui, &clean(note, NOTE_LIMIT));
        }
        if self.cut {
            small_note(
                ui,
                &format!("Only the first {MAX_RESOURCE_ROWS} resource values are listed."),
            );
        }
        if self.total == 0 {
            small_note(ui, "This APK has no resource values.");
            return;
        }
        let end = (self.from + self.rows.len()).min(self.total);
        let mut go = None;
        ui.horizontal(|ui| {
            ui.label(format!(
                "Values {}–{} of {}",
                self.from + 1,
                end,
                self.total
            ));
            match step_buttons(ui, &RES_PAGES, self.from > 0, end < self.total) {
                -1 => go = Some(self.from.saturating_sub(RES_PAGE)),
                1 => go = Some(end),
                _ => {}
            }
        });
        if let Some(from) = go {
            self.ask_page(from, id, out);
        }
        let row_h = ui.spacing().interact_size.y;
        let muted = palette_of(ui).muted;
        ScrollArea::both()
            .id_salt("wb-resources")
            .auto_shrink([false, false])
            .show_rows(ui, row_h, self.rows.len(), |ui, range| {
                Grid::new("wb-resources-grid")
                    .striped(true)
                    .num_columns(3)
                    .show(ui, |ui| {
                        for r in self.rows.get(range).unwrap_or(&[]) {
                            ui.add(Label::new(clean(&r.name, VALUE_LIMIT)).extend());
                            ui.add(
                                Label::new(RichText::new(clean(&r.value, VALUE_LIMIT)).monospace())
                                    .extend(),
                            );
                            ui.label(
                                RichText::new(format!("{:#010x} · {}", r.id, clean(&r.apk, 80)))
                                    .small()
                                    .color(muted),
                            );
                            ui.end_row();
                        }
                    });
            });
    }
}

/// How the Strings tab searches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QueryMode {
    #[default]
    Text,
    Regex,
    /// "Find likely secrets".
    Secrets,
}

/// What a click on a hit asks for.
#[derive(Clone, PartialEq, Eq)]
pub enum HitAction {
    FindUses(XrefTarget),
    Open(Place),
    /// "Copy all": the hits as shown, and how many rows.
    CopyAll(String, usize),
}

impl fmt::Debug for HitAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HitAction::FindUses(t) => write!(f, "FindUses({t:?})"),
            HitAction::Open(p) => write!(f, "Open({p:?})"),
            HitAction::CopyAll(t, n) => write!(f, "CopyAll({} bytes, {n} rows)", t.len()),
        }
    }
}

/// The hits as the Strings tab shows them, one per line (kind, snippet
/// with `…` where it is cut, place, and "Likely secret"), plain, at most
/// [`COPY_ALL_ROWS`] (M7 D13.5).
pub fn copy_all_text(hits: &[CodeHit]) -> String {
    let mut out = String::new();
    for hit in hits.iter().take(COPY_ALL_ROWS) {
        out.push_str(kind_label(hit.kind));
        out.push('\t');
        if hit.start_cut {
            out.push('…');
        }
        out.push_str(&clean(&hit.snippet, LINE_LIMIT));
        if hit.end_cut {
            out.push('…');
        }
        out.push('\t');
        out.push_str(&clean(&hit.place, NOTE_LIMIT));
        if !hit.secrets.is_empty() {
            out.push_str("\tLikely secret");
        }
        out.push('\n');
    }
    out
}

/// The Strings tab.
pub struct StringsView {
    pub text: String,
    pub mode: QueryMode,
    pub case_sensitive: bool,
    pub kinds: SearchKinds,
    pub(super) ask: Ask,
    results: Option<CodeResults>,
    /// The text of the search the results (or the one waited for) are of.
    results_for: Option<String>,
    /// Back or Forward restored another text: its results are gone.
    stale: bool,
}

impl Default for StringsView {
    fn default() -> Self {
        StringsView {
            text: String::new(),
            mode: QueryMode::Text,
            case_sensitive: false,
            kinds: SearchKinds::ALL,
            ask: Ask::default(),
            results: None,
            results_for: None,
            stale: false,
        }
    }
}

impl fmt::Debug for StringsView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "StringsView(text: {} bytes, {:?}, results: {:?})",
            self.text.len(),
            self.mode,
            self.results
        )
    }
}

impl StringsView {
    /// The search the form describes, or why it can't run.
    pub fn query(&self) -> Result<CodeSearch, &'static str> {
        let k = self.kinds;
        if !(k.strings || k.classes || k.methods || k.resources || k.native) {
            return Err(NO_KIND);
        }
        let typed = || {
            if self.text.is_empty() {
                Err(NO_TEXT)
            } else if self.text.len() > MAX_PATTERN_BYTES {
                Err(TOO_LONG)
            } else {
                Ok(())
            }
        };
        let query = match self.mode {
            QueryMode::Secrets => CodeQuery::Secrets,
            QueryMode::Text => {
                typed()?;
                CodeQuery::Text {
                    text: self.text.clone(),
                    case_sensitive: self.case_sensitive,
                }
            }
            QueryMode::Regex => {
                typed()?;
                CodeQuery::Regex(self.text.clone())
            }
        };
        Ok(CodeSearch { query, kinds: k })
    }

    /// Starts the search the form describes (a running one's answer is
    /// dropped): its request and search.
    pub fn start(&mut self) -> Option<(u64, CodeSearch)> {
        let search = self.query().ok()?;
        let request = self.ask.begin();
        self.results_for = Some(self.text.clone());
        self.stale = false;
        Some((request, search))
    }

    /// Back or Forward came to a search with text `q`: the text returns,
    /// and results of another text are dropped (Search again shows them).
    pub fn restore(&mut self, q: String) {
        if q.is_empty() {
            return;
        }
        if self.results_for.as_deref() != Some(q.as_str())
            && (self.results.is_some() || self.ask.waiting())
        {
            self.results = None;
            self.results_for = None;
            self.ask = Ask::default();
            self.stale = true;
        }
        self.text = q;
    }

    #[cfg(test)]
    pub fn has_results(&self) -> bool {
        self.results.is_some()
    }

    pub fn answer(&mut self, request: u64, update: WorkbenchUpdate) -> Result<(), WorkbenchUpdate> {
        if let Some(WorkbenchUpdate::SearchResults(r)) = self.ask.take(request, update)? {
            self.results = Some(r);
        }
        Ok(())
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: WorkbenchId,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<HitAction> {
        let mut go = false;
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.mode, QueryMode::Text, "Text");
            ui.radio_value(&mut self.mode, QueryMode::Regex, "Regex");
            ui.radio_value(&mut self.mode, QueryMode::Secrets, "Find likely secrets");
        });
        if self.mode != QueryMode::Secrets {
            ui.horizontal(|ui| {
                let field = ui.add(
                    TextEdit::singleline(&mut self.text)
                        .hint_text("Search text")
                        .desired_width(320.0),
                );
                if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    go = true;
                }
                if self.mode == QueryMode::Text {
                    ui.checkbox(&mut self.case_sensitive, "Match case");
                }
            });
        }
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.kinds.strings, "Strings");
            ui.checkbox(&mut self.kinds.classes, "Classes");
            ui.checkbox(&mut self.kinds.methods, "Methods");
            ui.checkbox(&mut self.kinds.resources, "Resources");
            ui.checkbox(&mut self.kinds.native, "Native strings");
        });
        let ready = self.query();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(ready.is_ok(), Button::new("Search"))
                .clicked()
            {
                go = true;
            }
            if let Err(reason) = ready {
                small_note(ui, reason);
            }
        });
        if go && let Some((request, search)) = self.start() {
            out.push(WorkbenchCommand::Search {
                id,
                search,
                request,
            });
        }
        self.ask.status_ui(ui, "Searching…");
        if self.stale && self.results.is_none() {
            small_note(ui, SEARCH_AGAIN);
        }
        let results = self.results.as_ref()?;
        let p = palette_of(ui);
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{} hits", results.hits.len()));
            if results.hits.is_empty() {
                ui.add_enabled(false, Button::new(COPY_ALL));
                small_note(ui, "No hits to copy");
            } else if ui.button(COPY_ALL).clicked() {
                let rows = results.hits.len().min(COPY_ALL_ROWS);
                action = Some(HitAction::CopyAll(copy_all_text(&results.hits), rows));
            }
        });
        if results.more {
            small_note(
                ui,
                &format!(
                    "Only the first {MAX_CODE_HITS} hits are shown (or the search hit its time limit)."
                ),
            );
        }
        for note in &results.notes {
            small_note(ui, &clean(note, NOTE_LIMIT));
        }
        let row_h = ui.spacing().interact_size.y;
        let font = FontId::monospace(ui.text_style_height(&egui::TextStyle::Monospace));
        ScrollArea::both()
            .id_salt("wb-strings")
            .auto_shrink([false, false])
            .show_rows(ui, row_h, results.hits.len(), |ui, range| {
                for hit in results.hits.get(range).unwrap_or(&[]) {
                    ui.horizontal(|ui| {
                        if let Some(a) = hit_row(ui, hit, &font, &p) {
                            action = Some(a);
                        }
                    });
                }
            });
        action
    }
}

fn kind_label(kind: CodeKind) -> &'static str {
    match kind {
        CodeKind::String => "String",
        CodeKind::Class => "Class",
        CodeKind::Method => "Method",
        CodeKind::Resource => "Resource",
        CodeKind::NativeString => "Native",
    }
}

/// One hit: its kind, the snippet with its marks, "Likely secret" when it
/// has secret ranges, its place, and Find uses / Open (a disabled one says
/// why beside it).
fn hit_row(ui: &mut Ui, hit: &CodeHit, font: &FontId, p: &Palette) -> Option<HitAction> {
    let mut action = None;
    ui.label(RichText::new(kind_label(hit.kind)).small().color(p.muted));
    if hit.start_cut {
        ui.label(RichText::new("…").color(p.muted));
    }
    ui.add(Label::new(hit_job(&hit.snippet, &hit.matches, &hit.secrets, font, p)).extend());
    if hit.end_cut {
        ui.label(RichText::new("…").color(p.muted));
    }
    if !hit.secrets.is_empty() {
        ui.label(
            RichText::new("Likely secret")
                .small()
                .strong()
                .color(p.warn_text),
        );
    }
    ui.label(
        RichText::new(clean(&hit.place, NOTE_LIMIT))
            .small()
            .color(p.muted),
    );
    match (&hit.key, hit.kind) {
        (Some(key), _) => {
            if ui.small_button("Find uses").clicked() {
                action = Some(HitAction::FindUses(key.clone()));
            }
        }
        (None, CodeKind::String | CodeKind::Class) => {
            ui.add_enabled(false, Button::new("Find uses").small());
            small_note(ui, KEY_TOO_LONG);
        }
        _ => {}
    }
    if matches!(hit.kind, CodeKind::Class | CodeKind::Method) {
        match open_place(hit) {
            Ok(place) => {
                if ui.small_button("Open").clicked() {
                    action = Some(HitAction::Open(place));
                }
            }
            Err(reason) => {
                ui.add_enabled(false, Button::new("Open").small());
                small_note(ui, reason);
            }
        }
    }
    action
}

/// A hit's snippet with its match ranges (accent) and secret ranges
/// (warning colour, over a match) drawn as backgrounds: seen without hover.
/// A range that isn't on a character boundary is widened to one.
pub fn hit_job(
    snippet: &str,
    matches: &[Range<usize>],
    secrets: &[Range<usize>],
    font: &FontId,
    p: &Palette,
) -> LayoutJob {
    let class = |b: usize| {
        if secrets.iter().any(|r| r.contains(&b)) {
            2
        } else if matches.iter().any(|r| r.contains(&b)) {
            1
        } else {
            0
        }
    };
    let format = |c: u8| match c {
        2 => TextFormat {
            font_id: font.clone(),
            color: p.on_accent,
            background: p.warn,
            ..Default::default()
        },
        1 => TextFormat {
            font_id: font.clone(),
            color: p.on_accent,
            background: p.accent,
            ..Default::default()
        },
        _ => TextFormat {
            font_id: font.clone(),
            color: p.text,
            background: Color32::TRANSPARENT,
            ..Default::default()
        },
    };
    let mut job = LayoutJob::default();
    let mut run_start = 0;
    let mut run_class = None;
    for (i, ch) in snippet.char_indices() {
        // A character is marked when any of its bytes is.
        let c = (i..i + ch.len_utf8()).map(class).max().unwrap_or(0);
        match run_class {
            Some(rc) if rc == c => {}
            Some(rc) => {
                job.append(snippet.get(run_start..i).unwrap_or(""), 0.0, format(rc));
                run_start = i;
                run_class = Some(c);
            }
            None => run_class = Some(c),
        }
    }
    if let Some(rc) = run_class {
        job.append(snippet.get(run_start..).unwrap_or(""), 0.0, format(rc));
    }
    job
}

/// Where Open on a hit leads: a class the app defines (a method hit opens
/// its class), or why it can't.
pub fn open_place(hit: &CodeHit) -> Result<Place, &'static str> {
    if !hit.defined {
        return Err(NOT_DEFINED);
    }
    match hit.kind {
        CodeKind::Class => match &hit.key {
            Some(XrefTarget::Class(descriptor)) => Ok(Place::Class(descriptor.clone())),
            _ => Err(NAME_CUT),
        },
        CodeKind::Method => {
            if hit.start_cut || hit.end_cut {
                return Err(NAME_CUT);
            }
            let head = hit.snippet.split('(').next().unwrap_or("");
            match head.rsplit_once('.') {
                Some((class, name)) if !class.is_empty() && !name.is_empty() => {
                    Ok(Place::Class(format!("L{};", class.replace('.', "/"))))
                }
                _ => Err(NAME_CUT),
            }
        }
        _ => Err("Only classes and methods open as code"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::DARK;
    use aemu_core::{CodeHit, CodeKind};

    fn texts_in(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    fn draw(f: impl FnMut(&mut Ui)) -> Vec<String> {
        let ctx = egui::Context::default();
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(900.0, 900.0),
            )),
            ..Default::default()
        };
        let mut f = f;
        let mut shown = vec![];
        for _ in 0..2 {
            let mut o = ctx.run_ui(input(), |ui| f(ui));
            o.textures_delta.clear();
            shown = texts_in(&o.shapes);
        }
        shown
    }

    #[test]
    fn manifest_text_sanitized() {
        let mut m = ManifestView::default();
        let request = m.ask.begin();
        let text =
            "<manifest\u{202e} package=\"x\">\n  <a b=\"\x07\x1b[31m\"/>\u{200f}\n</manifest>";
        assert!(
            m.answer(request, WorkbenchUpdate::Manifest(text.into(), true))
                .is_ok()
        );
        assert_eq!(m.lines().len(), 3);
        for line in m.lines() {
            assert!(
                !line
                    .chars()
                    .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{200f}'),
                "{line:?}"
            );
        }
        assert!(
            m.lines()[0].starts_with("<manifest package"),
            "{:?}",
            m.lines()[0]
        );
        // A stale answer changes nothing.
        assert!(
            m.answer(request, WorkbenchUpdate::Manifest("<other/>".into(), false))
                .is_err()
        );
        let shown = draw(|ui| m.ui(ui, WorkbenchId(1), &mut vec![]));
        assert!(
            shown.iter().any(|t| t.contains("cut")),
            "the cut is said: {shown:?}"
        );
    }

    fn hit(kind: CodeKind, snippet: &str) -> CodeHit {
        CodeHit {
            kind,
            snippet: snippet.into(),
            place: "base.apk!/classes.dex".into(),
            defined: true,
            matches: vec![],
            secrets: vec![],
            start_cut: false,
            end_cut: false,
            key: None,
        }
    }

    #[test]
    #[allow(
        clippy::single_range_in_vec_init,
        reason = "one range is the case tested"
    )]
    fn strings_hits_draw_secret_ranges_without_hover() {
        let snippet = "key=AKIAABCDEFGHIJKLMNOP end"; // secret-scan:allow (fake test key) nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let job = hit_job(snippet, &[0..3], &[4..24], &FontId::monospace(12.0), &DARK);
        assert_eq!(job.text, snippet);
        let at = |byte: usize| {
            job.sections
                .iter()
                .find(|s| s.byte_range.start.0 <= byte && byte < s.byte_range.end.0)
                .map(|s| s.format.background)
        };
        assert_eq!(at(1), Some(DARK.accent), "a match is marked");
        assert_eq!(at(10), Some(DARK.warn), "a secret is marked");
        assert_eq!(at(25), Some(egui::Color32::TRANSPARENT));
        // Drawn in the tab: the snippet and "Likely secret" with no hover.
        let mut v = StringsView {
            mode: QueryMode::Secrets,
            ..StringsView::default()
        };
        let (request, _) = v.start().expect("a secrets search needs no text");
        let mut h = hit(CodeKind::String, snippet);
        h.secrets = vec![4..24];
        h.key = Some(XrefTarget::Str(snippet.into()));
        assert!(
            v.answer(
                request,
                WorkbenchUpdate::SearchResults(CodeResults {
                    hits: vec![h],
                    more: true,
                    notes: vec!["A DEX file couldn't be read".into()],
                }),
            )
            .is_ok()
        );
        let shown = draw(|ui| {
            v.ui(ui, WorkbenchId(1), &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == snippet), "{shown:?}");
        assert!(
            shown.iter().any(|t| t.contains("Likely secret")),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t.contains("Find uses")), "{shown:?}");
        assert!(
            shown.iter().any(|t| t.contains("couldn't be read")),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t.contains("2000")),
            "the cap is said: {shown:?}"
        );
    }

    #[test]
    fn empty_text_search_says_why() {
        let v = StringsView::default();
        assert!(v.query().is_err());
        let mut v = StringsView {
            text: "x".repeat(aemu_core::MAX_PATTERN_BYTES + 1),
            ..StringsView::default()
        };
        assert!(v.start().is_none());
        v.text = "token".into();
        let (_, q) = v.start().expect("starts");
        assert!(matches!(q.query, aemu_core::CodeQuery::Text { .. }));
    }

    #[test]
    fn open_on_class_and_method_hits() {
        let mut c = hit(CodeKind::Class, "com.ex.Main");
        c.key = Some(XrefTarget::Class("Lcom/ex/Main;".into()));
        assert_eq!(open_place(&c), Ok(Place::Class("Lcom/ex/Main;".into())));
        let m = hit(CodeKind::Method, "com.ex.Main$Inner.run(int): void");
        assert_eq!(
            open_place(&m),
            Ok(Place::Class("Lcom/ex/Main$Inner;".into()))
        );
        let mut cut = m.clone();
        cut.start_cut = true;
        assert!(open_place(&cut).is_err());
        let mut referred = c.clone();
        referred.defined = false;
        assert!(open_place(&referred).is_err());
    }

    #[test]
    fn resources_show_notes_and_cut() {
        let mut r = ResourcesView::default();
        let request = r.ask.begin();
        let row = ResourceRow {
            apk: "base.apk".into(),
            id: 0x7f01_0001,
            name: "string/api\u{202e}_key".into(),
            value: "s3cr\x07et".into(),
        };
        assert!(
            r.answer(
                request,
                WorkbenchUpdate::Resources {
                    rows: vec![row],
                    total: 1,
                    notes: vec!["split.apk: resources couldn't be read".into()],
                    cut: true,
                },
            )
            .is_ok()
        );
        let shown = draw(|ui| r.ui(ui, WorkbenchId(1), &mut vec![]));
        assert!(shown.iter().any(|t| t == "string/api_key"), "{shown:?}");
        assert!(
            shown.iter().any(|t| t.contains("couldn't be read")),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t.contains("Only the first")),
            "{shown:?}"
        );
    }

    #[test]
    fn class_hit_without_key_says_why_find_uses_is_off() {
        let mut v = StringsView {
            text: "Main".into(),
            ..StringsView::default()
        };
        let (request, _) = v.start().expect("starts");
        let mut h = hit(CodeKind::Class, "com.ex.Main");
        h.key = None;
        assert!(
            v.answer(
                request,
                WorkbenchUpdate::SearchResults(CodeResults {
                    hits: vec![h],
                    more: false,
                    notes: vec![],
                }),
            )
            .is_ok()
        );
        let shown = draw(|ui| {
            v.ui(ui, WorkbenchId(1), &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == "Find uses"), "{shown:?}");
        assert!(shown.iter().any(|t| t == KEY_TOO_LONG), "{shown:?}");
    }

    #[test]
    fn resources_first_and_last_page_say_why() {
        let mut r = ResourcesView::default();
        let request = r.ask.begin();
        let rows: Vec<ResourceRow> = (0..RES_PAGE)
            .map(|n| ResourceRow {
                apk: "base.apk".into(),
                id: 0x7f01_0000 + n as u32,
                name: format!("string/s{n}"),
                value: "v".into(),
            })
            .collect();
        assert!(
            r.answer(
                request,
                WorkbenchUpdate::Resources {
                    rows,
                    total: RES_PAGE + 5,
                    notes: vec![],
                    cut: false,
                },
            )
            .is_ok()
        );
        let shown = draw(|ui| r.ui(ui, WorkbenchId(1), &mut vec![]));
        assert!(shown.iter().any(|t| t == "First page"), "{shown:?}");
    }
}
