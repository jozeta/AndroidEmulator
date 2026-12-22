//! Painting highlight marks: plain text plus the matcher's [`Mark`]s become
//! a `LayoutJob` whose runs carry their word's background and a text colour
//! that is readable on it.
//!
//! The text is untrusted and already plain; marks only add background
//! colours and never change the text, so a job's text always equals its
//! input.

use crate::theme::contrast;
use aemu_core::{HighlightColor, Highlighter, Mark, PresetColor, paint_runs};
use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, FontId, RichText, TextStyle, Ui, WidgetText};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::ops::Range;
use std::sync::Arc;

/// Entries a [`MarkCache`] keeps; the oldest are dropped past this.
pub const MAX_CACHE_ENTRIES: usize = 4096;

const DARK_TEXT: Color32 = Color32::from_rgb(0x11, 0x11, 0x11);
const MIN_CONTRAST: f64 = 4.5;

/// The background of a highlight colour: the same in both themes.
pub fn background(c: HighlightColor) -> Color32 {
    let [r, g, b] = match c {
        HighlightColor::Custom(rgb) => rgb,
        HighlightColor::Preset(p) => match p {
            PresetColor::Yellow => [0xFF, 0xE0, 0x66],
            PresetColor::Orange => [0xFF, 0xB8, 0x70],
            PresetColor::Red => [0xFF, 0x8A, 0x80],
            PresetColor::Pink => [0xF8, 0xA5, 0xD1],
            PresetColor::Purple => [0xC9, 0xB6, 0xFF],
            PresetColor::Blue => [0x8E, 0xC5, 0xFF],
            PresetColor::Teal => [0x7F, 0xDD, 0xD3],
            PresetColor::Green => [0xA8, 0xE6, 0xA1],
        },
    };
    Color32::from_rgb(r, g, b)
}

/// The text colour on `bg` (taken as opaque): `#111111` or white, whichever
/// reads better. For the few mid-tones where neither reaches 4.5:1, pure
/// black does, so the result always does.
pub fn text_on(bg: Color32) -> Color32 {
    let bg = Color32::from_rgb(bg.r(), bg.g(), bg.b());
    let (dark, white) = (contrast(DARK_TEXT, bg), contrast(Color32::WHITE, bg));
    if dark.max(white) < MIN_CONTRAST {
        Color32::BLACK
    } else if dark >= white {
        DARK_TEXT
    } else {
        Color32::WHITE
    }
}

/// The background of the word painting a run, if it has one.
pub fn run_background(hl: &Highlighter, word: Option<u16>) -> Option<Color32> {
    hl.color(word?).map(background)
}

/// Largest character boundary of `text` at or below `at`.
fn floor_boundary(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// `text` as a job: each run painted by a word gets that word's background
/// and a readable text colour; the rest keeps `color`. Marks that don't sit
/// on character boundaries are snapped down, so the text is never cut.
pub fn marked_job(
    text: &str,
    marks: &[Mark],
    hl: &Highlighter,
    font: &FontId,
    color: Color32,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    append_marked(&mut job, text, marks, hl, font, color);
    job
}

/// `text` appended to `job` as [`marked_job`] makes it (after what `job`
/// holds already, such as a line number).
pub fn append_marked(
    job: &mut LayoutJob,
    text: &str,
    marks: &[Mark],
    hl: &Highlighter,
    font: &FontId,
    color: Color32,
) {
    let plain = TextFormat {
        font_id: font.clone(),
        color,
        ..Default::default()
    };
    let first = job.sections.len();
    let mut pos = 0;
    for (range, word) in paint_runs(text.len(), marks) {
        let end = floor_boundary(text, range.end);
        let Some(piece) = text.get(pos..end).filter(|p| !p.is_empty()) else {
            continue;
        };
        let format = match run_background(hl, word) {
            Some(bg) => TextFormat {
                color: text_on(bg),
                background: bg,
                ..plain.clone()
            },
            None => plain.clone(),
        };
        job.append(piece, 0.0, format);
        pos = end;
    }
    if let Some(rest) = text.get(pos..).filter(|p| !p.is_empty()) {
        job.append(rest, 0.0, plain.clone());
    }
    if job.sections.len() == first {
        job.append(text, 0.0, plain);
    }
}

/// `text` for a label: plain rich text when there are no marks, so unmarked
/// rows cost nothing extra, else a marked job in the body or monospace font.
pub fn marked_text(
    ui: &Ui,
    text: &str,
    marks: &[Mark],
    hl: &Highlighter,
    mono: bool,
) -> WidgetText {
    if marks.is_empty() {
        let t = RichText::new(text);
        return if mono { t.monospace() } else { t }.into();
    }
    let style = if mono {
        TextStyle::Monospace
    } else {
        TextStyle::Body
    };
    let font = style.resolve(ui.style());
    marked_job(text, marks, hl, &font, ui.visuals().text_color()).into()
}

/// Marks per row key for rows drawn from changing data. Cleared when the
/// [`Highlighter`]'s generation changes, at most [`MAX_CACHE_ENTRIES`]
/// entries, the oldest dropped first.
pub struct MarkCache<K: Hash + Eq + Clone> {
    generation: Option<u64>,
    entries: HashMap<K, Arc<[Mark]>>,
    order: VecDeque<K>,
}

impl<K: Hash + Eq + Clone> Default for MarkCache<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Hash + Eq + Clone> std::fmt::Debug for MarkCache<K> {
    /// Counts only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MarkCache")
            .field("generation", &self.generation)
            .field("entries", &self.entries.len())
            .finish()
    }
}

impl<K: Hash + Eq + Clone> MarkCache<K> {
    pub fn new() -> Self {
        MarkCache {
            generation: None,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// The marks of `text`, kept under `key`. The key must name the text:
    /// the same key is not matched again.
    pub fn get_or(&mut self, hl: &Highlighter, key: K, text: &str) -> Arc<[Mark]> {
        if self.generation != Some(hl.generation()) {
            self.generation = Some(hl.generation());
            self.entries.clear();
            self.order.clear();
        }
        if let Some(found) = self.entries.get(&key) {
            return Arc::clone(found);
        }
        let marks: Arc<[Mark]> = hl.marks(text).into();
        while self.entries.len() >= MAX_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, Arc::clone(&marks));
        marks
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// A key that names a text: its hash and its length.
pub type TextKey = (u64, usize);

/// The [`TextKey`] of `text`.
pub fn text_key(text: &str) -> TextKey {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    h.write(text.as_bytes());
    (h.finish(), text.len())
}

/// Marks of texts drawn again and again (a view's labels), matched once per
/// text and word list: keyed by the text itself.
#[derive(Debug, Default)]
pub struct TextMarks {
    cache: MarkCache<TextKey>,
}

impl TextMarks {
    /// The marks of `text` (none without words).
    pub fn of(&mut self, hl: &Highlighter, text: &str) -> Arc<[Mark]> {
        if hl.is_empty() {
            return Arc::from([]);
        }
        self.cache.get_or(hl, text_key(text), text)
    }

    /// `text` for a label, its matches marked.
    pub fn text(&mut self, ui: &Ui, hl: &Highlighter, text: &str, mono: bool) -> WidgetText {
        let marks = self.of(hl, text);
        marked_text(ui, text, &marks, hl, mono)
    }

    /// The marks of `text` inside `parts` only (byte ranges of `text`, in
    /// order and apart): each part is matched on its own, so the text
    /// around it (the app's own wording) is never marked, and a match
    /// never runs from a part into it.
    pub fn of_parts(&mut self, hl: &Highlighter, text: &str, parts: &[Range<usize>]) -> Vec<Mark> {
        let mut out = Vec::new();
        for r in parts {
            if let Some(part) = text.get(r.clone()) {
                out.extend(shifted(&self.of(hl, part), r.start));
            }
        }
        out
    }
}

/// Most secret-rule matches drawn in one revealed text.
pub const MAX_REVEALED_SECRETS: usize = 1_000;

/// Phone text shown in full with nothing hidden (watched values, D8.7):
/// its secret-rule matches over the whole text get the secret look (a
/// colour, so they stand out; it wins where a highlight meets it), and its
/// Highlights words are marked. The job's text equals `text`.
pub fn revealed_job(
    text: &str,
    hl: &Highlighter,
    marks: &mut TextMarks,
    font: &FontId,
    color: Color32,
    p: &crate::theme::Palette,
) -> LayoutJob {
    let (found, _) = aemu_core::scan_all(text, MAX_REVEALED_SECRETS);
    let hits: Vec<super::logbuffer::Hit> = found
        .into_iter()
        .map(|h| super::logbuffer::Hit {
            start: h.start,
            end: h.end,
            label: "Secret",
        })
        .collect();
    let words = marks.of(hl, text);
    super::highlight::line_job(text, &[], &hits, &words, hl, font, color, p)
}

/// [`revealed_job`] for a label in the body or monospace font.
pub fn revealed_text(
    ui: &Ui,
    text: &str,
    hl: &Highlighter,
    marks: &mut TextMarks,
    mono: bool,
) -> WidgetText {
    let style = if mono {
        TextStyle::Monospace
    } else {
        TextStyle::Body
    };
    let font = style.resolve(ui.style());
    let p = crate::theme::palette_of(ui);
    revealed_job(text, hl, marks, &font, ui.visuals().text_color(), &p).into()
}

/// `marks` of a part of a text, as marks of the whole text where the part
/// starts at byte `by`.
pub fn shifted(marks: &[Mark], by: usize) -> Vec<Mark> {
    marks
        .iter()
        .map(|m| Mark {
            range: m.range.start.saturating_add(by)..m.range.end.saturating_add(by),
            word: m.word,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_core::HighlightWord;

    fn word(pattern: &str, color: HighlightColor) -> HighlightWord {
        HighlightWord {
            pattern: pattern.to_string(),
            regex: false,
            match_case: true,
            color,
            on: true,
            session_only: false,
        }
    }

    fn compile(words: &[HighlightWord], generation: u64) -> Highlighter {
        Highlighter::compile(words, generation).0
    }

    fn yellow() -> HighlightColor {
        HighlightColor::Preset(PresetColor::Yellow)
    }

    #[test]
    fn presets_have_at_least_4_5_contrast_with_their_text() {
        for p in PresetColor::ALL {
            let bg = background(HighlightColor::Preset(p));
            assert!(contrast(text_on(bg), bg) >= 4.5, "{p:?}");
        }
        assert_eq!(background(yellow()), Color32::from_rgb(0xFF, 0xE0, 0x66));
    }

    #[test]
    fn any_opaque_colour_gets_at_least_4_5() {
        // splitmix64, seeded
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        for _ in 0..10_000 {
            let v = next();
            let bg = Color32::from_rgb(v as u8, (v >> 8) as u8, (v >> 16) as u8);
            assert!(contrast(text_on(bg), bg) >= 4.5, "{bg:?}");
        }
    }

    #[test]
    fn marked_job_backgrounds_follow_paint_runs() {
        let hl = compile(&[word("b", yellow())], 1);
        let text = "abc";
        let marks = hl.marks(text);
        let job = marked_job(text, &marks, &hl, &FontId::monospace(12.0), Color32::GRAY);
        assert_eq!(job.text, text);
        let bg = background(yellow());
        let shown: Vec<(&str, Color32)> = job
            .sections
            .iter()
            .map(|s| {
                (
                    &job.text[s.byte_range.start.0..s.byte_range.end.0],
                    s.format.background,
                )
            })
            .collect();
        assert_eq!(
            shown,
            vec![
                ("a", Color32::TRANSPARENT),
                ("b", bg),
                ("c", Color32::TRANSPARENT)
            ]
        );
        assert_eq!(job.sections[1].format.color, text_on(bg));
    }

    #[test]
    fn marked_job_on_multibyte_text_keeps_every_char() {
        let hl = compile(&[word("é", yellow()), word("😀", yellow())], 1);
        let text = "aé😀b\u{301}é";
        let marks = hl.marks(text);
        assert!(!marks.is_empty());
        let job = marked_job(text, &marks, &hl, &FontId::monospace(12.0), Color32::GRAY);
        assert_eq!(job.text, text);
        // a mark off a boundary is snapped, the text still whole
        let bad = [Mark {
            range: 2..3,
            word: 0,
        }];
        let job = marked_job(text, &bad, &hl, &FontId::monospace(12.0), Color32::GRAY);
        assert_eq!(job.text, text);
    }

    #[test]
    fn wrapped_job_keeps_background_across_rows() {
        let hl = compile(&[word("bbbbbbbbbbbbbbbb", yellow())], 1);
        let text = "aaaa bbbbbbbbbbbbbbbb cccc";
        let marks = hl.marks(text);
        let mut job = marked_job(text, &marks, &hl, &FontId::monospace(12.0), Color32::GRAY);
        job.wrap.max_width = 60.0;
        let ctx = egui::Context::default();
        let mut galley = None;
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            galley = Some(ui.painter().layout_job(job.clone()));
        });
        out.textures_delta.clear();
        let galley = galley.expect("laid out");
        assert!(galley.rows.len() > 1, "the job should wrap");
        let bg = background(yellow());
        let mut chars = text.char_indices();
        let mut marked = String::new();
        let mut rows_with_marked = 0;
        for row in &galley.rows {
            let before = marked.len();
            for glyph in &row.glyphs {
                let (at, c) = chars.next().expect("a char per glyph");
                assert_eq!(glyph.chr, c);
                if galley
                    .job
                    .format_at_byte(egui::text::ByteIndex(at))
                    .background
                    == bg
                {
                    marked.push(c);
                }
            }
            if marked.len() > before {
                rows_with_marked += 1;
            }
        }
        assert_eq!(marked, "bbbbbbbbbbbbbbbb");
        assert!(rows_with_marked > 1, "the marked range should span rows");
    }

    #[test]
    fn revealed_job_shows_secrets_in_full_with_the_secret_look() {
        let p = crate::theme::DARK;
        let hl = compile(&[word("user", yellow())], 1);
        let secret = format!("ghp_{}", "a1".repeat(18)); // secret-scan:allow
        let text = format!("user {secret} end");
        let mut marks = TextMarks::default();
        let job = revealed_job(&text, &hl, &mut marks, &FontId::monospace(12.0), p.text, &p);
        assert_eq!(job.text, text, "nothing hidden or cut");
        let at = text.find(&secret).unwrap();
        let background_at = |i: usize| {
            job.sections
                .iter()
                .find(|s| s.byte_range.start.0 <= i && i < s.byte_range.end.0)
                .map(|s| s.format.background)
        };
        for i in at..at + secret.len() {
            assert_eq!(background_at(i), Some(p.warn), "byte {i}");
        }
        for i in 0..4 {
            assert_eq!(background_at(i), Some(background(yellow())), "the word");
        }
        assert_ne!(background_at(text.len() - 1), Some(p.warn));
    }

    #[test]
    fn no_marks_is_plain_text() {
        let hl = compile(&[], 1);
        let job = marked_job("hello", &[], &hl, &FontId::monospace(12.0), Color32::GRAY);
        assert_eq!(job.sections.len(), 1);
        assert_eq!(job.sections[0].format.background, Color32::TRANSPARENT);
        assert_eq!(job.text, "hello");
        let empty = marked_job("", &[], &hl, &FontId::monospace(12.0), Color32::GRAY);
        assert_eq!(empty.text, "");
    }

    #[test]
    fn marked_text_is_plain_without_marks_and_a_job_with_them() {
        let hl = compile(&[word("b", yellow())], 1);
        let ctx = egui::Context::default();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            assert!(matches!(
                marked_text(ui, "abc", &[], &hl, true),
                WidgetText::RichText(_)
            ));
            let marks = hl.marks("abc");
            assert!(matches!(
                marked_text(ui, "abc", &marks, &hl, false),
                WidgetText::LayoutJob(_)
            ));
        });
        out.textures_delta.clear();
    }

    #[test]
    fn cache_clears_on_new_generation_and_caps_entries() {
        let one = compile(&[word("a", yellow())], 1);
        let mut cache: MarkCache<usize> = MarkCache::new();
        assert_eq!(cache.get_or(&one, 0, "a").len(), 1);
        // the same key is not matched again
        assert_eq!(cache.get_or(&one, 0, "zzz").len(), 1);
        assert_eq!(cache.len(), 1);
        let two = compile(&[word("z", yellow())], 2);
        assert_eq!(cache.get_or(&two, 0, "zzz").len(), 3);
        assert_eq!(cache.len(), 1);
        for k in 1..(MAX_CACHE_ENTRIES + 10) {
            cache.get_or(&two, k, "a");
        }
        assert_eq!(cache.len(), MAX_CACHE_ENTRIES);
        // the oldest (key 0) was dropped, so it is matched again
        assert_eq!(cache.get_or(&two, 0, "z").len(), 1);
        assert!(cache.len() <= MAX_CACHE_ENTRIES);
    }
}
