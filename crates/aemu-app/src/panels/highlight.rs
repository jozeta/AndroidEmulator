//! Syntax colours for the inspector's Body and Raw views (HTML, XML, JSON
//! and the HTTP head) and, through `syntax`, for the file viewer's code
//! and data formats.
//!
//! The input is untrusted and already made plain (`sanitize_text`): the
//! highlighter only picks colours for pieces of the text shown, never
//! interprets it (no entity is expanded, nothing is rendered or run). It
//! is a small hand-written tokenizer that moves forward only, so it runs in
//! linear time; past [`MAX_HIGHLIGHT`] bytes the text stays plain.

use super::logbuffer::Hit;
use super::marks::{run_background, text_on};
use super::syntax::{self, Steps};
use crate::theme::Palette;
use aemu_core::{Highlighter, Mark, paint_runs};
use egui::Color32;
use egui::text::{LayoutJob, TextFormat};
use std::ops::Range;

/// Bytes of a text that get colours; the rest is plain.
pub const MAX_HIGHLIGHT: usize = 256 * 1024;

/// What a text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the code and data formats are chosen by the file viewer"
    )
)]
pub enum Lang {
    Html,
    Xml,
    Json,
    /// A start line, then `Name: value` header lines.
    HttpHead,
    JavaScript,
    TypeScript,
    Css,
    Sql,
    Yaml,
    Ini,
    Shell,
    Kotlin,
    Java,
    Smali,
    Markdown,
    /// No colours.
    Plain,
}

impl Lang {
    #[cfg(test)]
    pub const ALL: [Lang; 16] = [
        Lang::Html,
        Lang::Xml,
        Lang::Json,
        Lang::HttpHead,
        Lang::JavaScript,
        Lang::TypeScript,
        Lang::Css,
        Lang::Sql,
        Lang::Yaml,
        Lang::Ini,
        Lang::Shell,
        Lang::Kotlin,
        Lang::Java,
        Lang::Smali,
        Lang::Markdown,
        Lang::Plain,
    ];
}

/// What a piece of text is, for its colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Plain,
    Tag,
    AttrName,
    AttrValue,
    Comment,
    /// A doctype, processing instruction, CDATA section or entity.
    Special,
    Key,
    Str,
    Number,
    /// `true`, `false`, `null`.
    Literal,
    StartLine,
    HeaderName,
    HeaderValue,
    /// A language keyword (`const`, `select`, `.method`).
    Keyword,
    /// A type or class name, an annotation, a variable.
    Type,
    /// Operators and brackets.
    Punct,
}

impl Role {
    #[cfg(test)]
    pub const ALL: [Role; 16] = [
        Role::Plain,
        Role::Tag,
        Role::AttrName,
        Role::AttrValue,
        Role::Comment,
        Role::Special,
        Role::Key,
        Role::Str,
        Role::Number,
        Role::Literal,
        Role::StartLine,
        Role::HeaderName,
        Role::HeaderValue,
        Role::Keyword,
        Role::Type,
        Role::Punct,
    ];
}

/// A piece of text (byte range) and what it is.
pub type Span = (Range<usize>, Role);

/// The colour of `role` in palette `p`; `text` for plain text.
pub fn role_color(role: Role, p: &Palette, text: Color32) -> Color32 {
    match role {
        Role::Plain | Role::HeaderValue | Role::Punct => text,
        Role::Tag | Role::Key | Role::StartLine | Role::HeaderName | Role::Keyword => p.accent,
        Role::AttrName | Role::Number | Role::Type => p.warn_text,
        Role::AttrValue | Role::Str => p.ok_text,
        Role::Comment => p.muted,
        Role::Special | Role::Literal => p.bad_text,
    }
}

/// Collects spans; neighbours of the same role become one.
#[derive(Default)]
pub(super) struct Out {
    spans: Vec<Span>,
}

impl Out {
    pub(super) fn into_spans(self) -> Vec<Span> {
        self.spans
    }

    pub(super) fn push(&mut self, start: usize, end: usize, role: Role) {
        if end <= start {
            return;
        }
        if let Some((last, r)) = self.spans.last_mut()
            && *r == role
            && last.end == start
        {
            last.end = end;
            return;
        }
        self.spans.push((start..end, role));
    }
}

/// Where `pat` next starts at or after byte `from` (a char boundary).
fn find_from(t: &str, from: usize, pat: &str) -> Option<usize> {
    t.get(from..)?.find(pat).map(|p| p + from)
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// The pieces of `text` (in order, touching, covering all of it): the
/// first [`MAX_HIGHLIGHT`] bytes tokenized as `lang`, the rest plain.
pub fn spans(text: &str, lang: Lang) -> Vec<Span> {
    spans_capped(text, lang, MAX_HIGHLIGHT).0
}

/// Like [`spans`] with the cap `max_bytes`. The flag says the colours
/// stopped early: the text was longer than the cap, or a tokenizer used
/// up its step budget (4 steps per byte). The rest is plain.
pub fn spans_capped(text: &str, lang: Lang, max_bytes: usize) -> (Vec<Span>, bool) {
    let mut cap = text.len().min(max_bytes);
    while !text.is_char_boundary(cap) {
        cap -= 1;
    }
    let head = text.get(..cap).unwrap_or("");
    let mut out = Out::default();
    let mut steps = Steps::per_byte(cap);
    match lang {
        Lang::Html | Lang::Xml => markup(head, &mut out),
        Lang::Json => json(head, &mut out),
        Lang::HttpHead => http_head(head, &mut out),
        _ => syntax::tokenize(head, lang, &mut out, &mut steps),
    }
    out.push(cap, text.len(), Role::Plain);
    (out.into_spans(), cap < text.len() || steps.exhausted())
}

/// HTML and XML: tags with their attributes, comments, doctypes,
/// processing instructions, CDATA and entities.
fn markup(t: &str, out: &mut Out) {
    let b = t.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        match b[i] {
            b'<' => {
                let rest = &t[i..];
                let next = b.get(i + 1).copied().unwrap_or(0);
                if rest.starts_with("<!--") {
                    let end = find_from(t, i + 4, "-->").map_or(n, |e| e + 3);
                    out.push(i, end, Role::Comment);
                    i = end;
                } else if rest.starts_with("<![CDATA[") {
                    let end = find_from(t, i + 9, "]]>").map_or(n, |e| e + 3);
                    out.push(i, end, Role::Special);
                    i = end;
                } else if next == b'!' || next == b'?' {
                    let end = find_from(t, i + 2, ">").map_or(n, |e| e + 1);
                    out.push(i, end, Role::Special);
                    i = end;
                } else if next == b'/'
                    || next.is_ascii_alphabetic()
                    || next == b'_'
                    || next == b':'
                    || next >= 0x80
                {
                    i = tag(t, i, out);
                } else {
                    out.push(i, i + 1, Role::Plain);
                    i += 1;
                }
            }
            b'&' => {
                let mut j = i + 1;
                if b.get(j) == Some(&b'#') {
                    j += 1;
                }
                let name = j;
                while j < n && j - name < 32 && b[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if j > name && b.get(j) == Some(&b';') {
                    out.push(i, j + 1, Role::Special);
                    i = j + 1;
                } else {
                    out.push(i, i + 1, Role::Plain);
                    i += 1;
                }
            }
            _ => {
                let mut j = i + 1;
                while j < n && b[j] != b'<' && b[j] != b'&' {
                    j += 1;
                }
                out.push(i, j, Role::Plain);
                i = j;
            }
        }
    }
}

/// One tag from its `<` at `start`: its name, attributes and end. Returns
/// where the text goes on (the end of the text for an unterminated tag; a
/// new `<` ends it too).
fn tag(t: &str, start: usize, out: &mut Out) -> usize {
    let b = t.as_bytes();
    let n = b.len();
    let ends_name = |c: u8| is_space(c) || matches!(c, b'>' | b'/' | b'<' | b'=' | b'"' | b'\'');
    let mut i = start + 1;
    if b.get(i) == Some(&b'/') {
        i += 1;
    }
    while i < n && !ends_name(b[i]) {
        i += 1;
    }
    out.push(start, i, Role::Tag);
    // A quoted value from `i` (at its quote) to its closing quote.
    let quoted = |i: usize| {
        let q = b[i];
        let mut j = i + 1;
        while j < n && b[j] != q {
            j += 1;
        }
        (j + 1).min(n)
    };
    while i < n {
        match b[i] {
            c if is_space(c) => {
                let mut j = i;
                while j < n && is_space(b[j]) {
                    j += 1;
                }
                out.push(i, j, Role::Plain);
                i = j;
            }
            b'>' => {
                out.push(i, i + 1, Role::Tag);
                return i + 1;
            }
            b'/' if b.get(i + 1) == Some(&b'>') => {
                out.push(i, i + 2, Role::Tag);
                return i + 2;
            }
            b'<' => return i,
            b'=' => {
                out.push(i, i + 1, Role::Plain);
                i += 1;
                let mut j = i;
                while j < n && is_space(b[j]) {
                    j += 1;
                }
                out.push(i, j, Role::Plain);
                i = j;
                if i >= n {
                    break;
                }
                let end = if b[i] == b'"' || b[i] == b'\'' {
                    quoted(i)
                } else {
                    let mut j = i;
                    while j < n && !is_space(b[j]) && b[j] != b'>' && b[j] != b'<' {
                        j += 1;
                    }
                    j
                };
                out.push(i, end, Role::AttrValue);
                i = end;
            }
            b'"' | b'\'' => {
                let end = quoted(i);
                out.push(i, end, Role::AttrValue);
                i = end;
            }
            _ => {
                let mut j = i;
                while j < n && !ends_name(b[j]) {
                    j += 1;
                }
                if j == i {
                    // A lone `/`.
                    out.push(i, i + 1, Role::Tag);
                    i += 1;
                } else {
                    out.push(i, j, Role::AttrName);
                    i = j;
                }
            }
        }
    }
    n
}

/// The length of the UTF-8 character starting with byte `b`.
fn char_len(b: u8) -> usize {
    match b {
        0xF0.. => 4,
        0xE0.. => 3,
        0xC0.. => 2,
        _ => 1,
    }
}

/// JSON: keys, strings, numbers and literals. A string ends at its line's
/// end when its quote is missing.
fn json(t: &str, out: &mut Out) {
    let b = t.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        match b[i] {
            b'"' => {
                let mut j = i + 1;
                while j < n && b[j] != b'\n' {
                    match b[j] {
                        b'\\' => {
                            j += 1;
                            if j < n && b[j] != b'\n' {
                                j += char_len(b[j]);
                            }
                        }
                        b'"' => {
                            j += 1;
                            break;
                        }
                        c => j += char_len(c),
                    }
                }
                let j = j.min(n);
                let mut k = j;
                while k < n && is_space(b[k]) {
                    k += 1;
                }
                let role = if b.get(k) == Some(&b':') {
                    Role::Key
                } else {
                    Role::Str
                };
                out.push(i, j, role);
                i = j;
            }
            b'-' | b'0'..=b'9' => {
                let mut j = i + 1;
                while j < n
                    && (b[j].is_ascii_digit() || matches!(b[j], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    j += 1;
                }
                out.push(i, j, Role::Number);
                i = j;
            }
            c if c.is_ascii_alphabetic() => {
                let mut j = i + 1;
                while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                let role = match &t[i..j] {
                    "true" | "false" | "null" => Role::Literal,
                    _ => Role::Plain,
                };
                out.push(i, j, role);
                i = j;
            }
            c => {
                let j = (i + char_len(c)).min(n);
                out.push(i, j, Role::Plain);
                i = j;
            }
        }
    }
}

/// The HTTP head: the start line, then `Name: value` lines up to the first
/// empty line; anything after it is plain.
fn http_head(t: &str, out: &mut Out) {
    let mut start = 0;
    let mut first = true;
    let mut ended = false;
    for line in t.split('\n') {
        let end = start + line.len();
        if ended {
            out.push(start, end, Role::Plain);
        } else if first {
            out.push(start, end, Role::StartLine);
            first = false;
        } else if line.is_empty() {
            ended = true;
        } else if let Some(c) = line.find(':').filter(|&c| c > 0) {
            out.push(start, start + c, Role::HeaderName);
            out.push(start + c, start + c + 1, Role::Plain);
            out.push(start + c + 1, end, Role::HeaderValue);
        } else {
            out.push(start, end, Role::Plain);
        }
        if end < t.len() {
            out.push(end, end + 1, Role::Plain);
        }
        start = end + 1;
    }
}

/// `spans` of `text` cut at its line breaks: for each line, its pieces
/// with ranges into the line.
pub fn by_line(text: &str, spans: &[Span]) -> Vec<Vec<Span>> {
    let mut out = Vec::new();
    let mut si = 0;
    let mut start = 0;
    for line in text.split('\n') {
        let end = start + line.len();
        let mut pieces = Vec::new();
        while si < spans.len() && spans[si].0.end <= start {
            si += 1;
        }
        let mut k = si;
        while k < spans.len() && spans[k].0.start < end {
            let (r, role) = &spans[k];
            let (a, z) = (r.start.max(start), r.end.min(end));
            if z > a {
                pieces.push((a - start..z - start, *role));
            }
            if r.end <= end {
                k += 1;
            } else {
                break;
            }
        }
        si = k;
        out.push(pieces);
        start = end + 1;
    }
    out
}

/// One line of plain text with its syntax pieces (`colors`, ranges into
/// the line), its secret hits and its highlight `marks` (ranges into the
/// line, from `hl`). Where they meet, the secret look wins (it keeps the
/// Logcat look), then the highlight's background and text colour, then the
/// syntax colour. `colors` and `hits` are in order and don't overlap (as
/// `spans` and `hits_of` make them), so the line is walked once.
#[expect(
    clippy::too_many_arguments,
    reason = "the line, its three kinds of pieces, the matcher, the font and the colours"
)]
pub fn line_job(
    line: &str,
    colors: &[Span],
    hits: &[Hit],
    marks: &[Mark],
    hl: &Highlighter,
    font: &egui::FontId,
    text: Color32,
    p: &Palette,
) -> LayoutJob {
    let runs = paint_runs(line.len(), marks);
    let mut cuts: Vec<usize> = vec![0, line.len()];
    for (r, _) in colors {
        cuts.extend([r.start, r.end]);
    }
    for h in hits {
        cuts.extend([h.start, h.end]);
    }
    for (r, word) in &runs {
        if word.is_some() {
            cuts.extend([r.start, r.end]);
        }
    }
    cuts.retain(|&c| c <= line.len() && line.is_char_boundary(c));
    cuts.sort_unstable();
    cuts.dedup();
    let plain = TextFormat {
        font_id: font.clone(),
        color: text,
        ..Default::default()
    };
    let mut job = LayoutJob::default();
    let mut ci = 0;
    let mut ri = 0;
    let mut hi = 0;
    for w in cuts.windows(2) {
        let (a, z) = (w[0], w[1]);
        while ri < runs.len() && runs[ri].0.end <= a {
            ri += 1;
        }
        let marked = runs
            .get(ri)
            .filter(|(r, _)| r.start <= a)
            .and_then(|(_, word)| run_background(hl, *word));
        while hi < hits.len() && hits[hi].end <= a {
            hi += 1;
        }
        let secret = hits.get(hi).is_some_and(|h| h.start <= a && a < h.end);
        let format = if secret {
            TextFormat {
                color: p.on_accent,
                background: p.warn,
                ..plain.clone()
            }
        } else if let Some(bg) = marked {
            TextFormat {
                color: text_on(bg),
                background: bg,
                ..plain.clone()
            }
        } else {
            while ci < colors.len() && colors[ci].0.end <= a {
                ci += 1;
            }
            let role = colors
                .get(ci)
                .filter(|(r, _)| r.start <= a)
                .map_or(Role::Plain, |(_, role)| *role);
            TextFormat {
                color: role_color(role, p, text),
                ..plain.clone()
            }
        };
        job.append(&line[a..z], 0.0, format);
    }
    if job.sections.is_empty() {
        job.append(line, 0.0, plain);
    }
    job
}

/// `text` made plain (`sanitize_text`) and coloured as `lang`, in
/// monospace. Colours only: nothing in the text is interpreted.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the whole-text form; the inspector's rows are virtualised and drawn per line with line_job"
    )
)]
pub fn highlight(text: &str, lang: Lang, palette: &Palette) -> LayoutJob {
    let plain = aemu_core::sanitize_text(text);
    let s = spans(&plain, lang);
    let font = egui::FontId::monospace(12.0);
    let mut job = LayoutJob::default();
    for (r, role) in s {
        let format = TextFormat {
            font_id: font.clone(),
            color: role_color(role, palette, palette.text),
            ..Default::default()
        };
        job.append(&plain[r], 0.0, format);
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::marks::{background, text_on};
    use crate::theme::{DARK, LIGHT};
    use aemu_core::{HighlightColor, HighlightWord, Highlighter, PresetColor};

    fn highlighter(pattern: &str) -> Highlighter {
        let word = HighlightWord {
            pattern: pattern.to_string(),
            regex: false,
            match_case: true,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        };
        Highlighter::compile(&[word], 1).0
    }

    /// The (text, background, colour) of each section of a job.
    fn pieces(job: &LayoutJob) -> Vec<(&str, Color32, Color32)> {
        job.sections
            .iter()
            .map(|s| {
                (
                    &job.text[s.byte_range.start.0..s.byte_range.end.0],
                    s.format.background,
                    s.format.color,
                )
            })
            .collect()
    }

    #[test]
    fn line_job_secret_wins_over_highlight() {
        let hl = highlighter("secret");
        let line = "a secret b";
        let marks = hl.marks(line);
        let hits = [Hit {
            start: 2,
            end: 8,
            label: "x",
        }];
        let font = egui::FontId::monospace(12.0);
        let job = line_job(line, &[], &hits, &marks, &hl, &font, DARK.text, &DARK);
        let mid = pieces(&job).into_iter().find(|p| p.0 == "secret").unwrap();
        assert_eq!(mid.1, DARK.warn);
        assert_eq!(mid.2, DARK.on_accent);
    }

    #[test]
    fn line_job_highlight_wins_over_syntax() {
        let hl = highlighter("key");
        let line = "\"key\": 1";
        let marks = hl.marks(line);
        let colors = vec![(0..5, Role::Key), (5..8, Role::Plain)];
        let font = egui::FontId::monospace(12.0);
        let job = line_job(line, &colors, &[], &marks, &hl, &font, LIGHT.text, &LIGHT);
        let bg = background(HighlightColor::Preset(PresetColor::Yellow));
        let p = pieces(&job);
        let key = p.iter().find(|p| p.0 == "key").unwrap();
        assert_eq!((key.1, key.2), (bg, text_on(bg)));
        // the quote beside it is still syntax-coloured, no background
        let quote = p.iter().find(|p| p.0 == "\"").unwrap();
        assert_eq!(quote.1, Color32::TRANSPARENT);
        assert_eq!(quote.2, role_color(Role::Key, &LIGHT, LIGHT.text));
        assert_eq!(job.text, line);
    }

    /// The coloured pieces of `text` (Plain left out).
    fn roles(text: &str, lang: Lang) -> Vec<(&str, Role)> {
        let s = spans(text, lang);
        covers(text, &s);
        s.into_iter()
            .filter(|(_, r)| *r != Role::Plain)
            .map(|(range, r)| (&text[range], r))
            .collect()
    }

    /// The spans are in order, touch, and cover the whole text.
    fn covers(text: &str, s: &[(std::ops::Range<usize>, Role)]) {
        let mut at = 0;
        for (r, _) in s {
            assert_eq!(r.start, at, "{s:?}");
            assert!(r.end > r.start, "{s:?}");
            assert!(text.is_char_boundary(r.end));
            at = r.end;
        }
        assert_eq!(at, text.len());
    }

    #[test]
    fn html_tags_attributes_comments_doctype_and_entities() {
        let got = roles(
            "<!DOCTYPE html><a href=\"/x\" id=k>Hi &amp; bye</a><!-- note -->",
            Lang::Html,
        );
        assert_eq!(
            got,
            [
                ("<!DOCTYPE html>", Role::Special),
                ("<a", Role::Tag),
                ("href", Role::AttrName),
                ("\"/x\"", Role::AttrValue),
                ("id", Role::AttrName),
                ("k", Role::AttrValue),
                (">", Role::Tag),
                ("&amp;", Role::Special),
                ("</a>", Role::Tag),
                ("<!-- note -->", Role::Comment),
            ]
        );
        // A lone < or & is text.
        assert_eq!(roles("a < b && c", Lang::Html), []);
        // Self-closing; neighbours of one colour are one piece.
        assert_eq!(roles("<br/>", Lang::Html), [("<br/>", Role::Tag)]);
    }

    #[test]
    fn xml_processing_instructions_and_cdata() {
        let got = roles(
            "<?xml version=\"1.0\"?><r a='1'><![CDATA[<x>]]></r>",
            Lang::Xml,
        );
        assert_eq!(
            got,
            [
                ("<?xml version=\"1.0\"?>", Role::Special),
                ("<r", Role::Tag),
                ("a", Role::AttrName),
                ("'1'", Role::AttrValue),
                (">", Role::Tag),
                ("<![CDATA[<x>]]>", Role::Special),
                ("</r>", Role::Tag),
            ]
        );
    }

    #[test]
    fn json_keys_strings_numbers_and_literals() {
        let got = roles(
            "{\"a\": \"x\\\"y\", \"n\" : -1.5e3, \"t\": [true, null, false]}",
            Lang::Json,
        );
        assert_eq!(
            got,
            [
                ("\"a\"", Role::Key),
                ("\"x\\\"y\"", Role::Str),
                ("\"n\"", Role::Key),
                ("-1.5e3", Role::Number),
                ("\"t\"", Role::Key),
                ("true", Role::Literal),
                ("null", Role::Literal),
                ("false", Role::Literal),
            ]
        );
        // A word that only starts like a literal is not one.
        assert_eq!(roles("[nullx]", Lang::Json), []);
    }

    #[test]
    fn http_head_start_line_names_and_values() {
        let got = roles(
            "HTTP/1.1 200\nContent-Type: text/html\nX-Empty:\nno colon\n\nbody: not a header",
            Lang::HttpHead,
        );
        assert_eq!(
            got,
            [
                ("HTTP/1.1 200", Role::StartLine),
                ("Content-Type", Role::HeaderName),
                (" text/html", Role::HeaderValue),
                ("X-Empty", Role::HeaderName),
            ]
        );
    }

    #[test]
    fn unterminated_tags_comments_and_strings_end_at_the_text_end() {
        for (text, lang) in [
            ("<a href=\"x", Lang::Html),
            ("<a href=", Lang::Html),
            ("<a", Lang::Html),
            ("<", Lang::Html),
            ("<!-- open", Lang::Html),
            ("<!DOCTYPE", Lang::Xml),
            ("<![CDATA[x", Lang::Xml),
            ("&amp", Lang::Html),
            ("{\"a", Lang::Json),
            ("\"a\\", Lang::Json),
            ("-", Lang::Json),
            ("HTTP/1.1", Lang::HttpHead),
            ("", Lang::Json),
            ("é<ü a=ö>", Lang::Html),
        ] {
            covers(text, &spans(text, lang));
        }
        assert_eq!(
            roles("<!-- open\nstill", Lang::Html),
            [("<!-- open\nstill", Role::Comment)]
        );
        // A JSON string stops at the line's end.
        assert_eq!(
            roles("\"a\n\"b\"", Lang::Json),
            [("\"a", Role::Str), ("\"b\"", Role::Str)]
        );
    }

    #[test]
    fn many_attributes_stay_linear() {
        let mut text = String::from("<x");
        for i in 0..50_000 {
            text.push_str(&format!(" a{i}=\"v\""));
        }
        let start = std::time::Instant::now();
        let s = spans(&text, Lang::Html);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        covers(&text, &s);
        // About 550 KB: the first 256 KiB get colours.
        assert!(s.iter().filter(|(_, r)| *r == Role::AttrName).count() >= 20_000);
        // Nothing but tag openers.
        let text = "<a".repeat(100_000);
        let start = std::time::Instant::now();
        covers(&text, &spans(&text, Lang::Html));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn past_the_cap_the_text_is_plain() {
        let unit = "<b>é</b>";
        let text = unit.repeat(MAX_HIGHLIGHT / unit.len() + 100);
        let s = spans(&text, Lang::Html);
        covers(&text, &s);
        let (last, role) = s.last().expect("spans");
        assert_eq!(*role, Role::Plain);
        assert!(last.start <= MAX_HIGHLIGHT && last.end == text.len());
        assert!(
            s.iter()
                .filter(|(_, r)| *r != Role::Plain)
                .all(|(r, _)| r.end <= MAX_HIGHLIGHT)
        );
    }

    #[test]
    fn spans_split_into_lines() {
        let text = "<a\nb=\"1\n2\">x";
        let s = spans(text, Lang::Html);
        let lines = by_line(text, &s);
        let parts: Vec<Vec<(&str, Role)>> = text
            .split('\n')
            .zip(&lines)
            .map(|(line, l)| {
                l.iter()
                    .map(|(r, role)| (&line[r.clone()], *role))
                    .collect()
            })
            .collect();
        assert_eq!(parts[0], [("<a", Role::Tag)]);
        assert_eq!(
            parts[1],
            [
                ("b", Role::AttrName),
                ("=", Role::Plain),
                ("\"1", Role::AttrValue)
            ]
        );
        assert_eq!(
            parts[2],
            [
                ("2\"", Role::AttrValue),
                (">", Role::Tag),
                ("x", Role::Plain)
            ]
        );
    }

    #[test]
    fn highlight_sanitizes_and_only_colours() {
        let job = highlight("<a\u{1b}[31m x=\"\u{202e}\">", Lang::Html, &DARK);
        assert!(!job.text.contains('\u{1b}'));
        assert!(!job.text.contains('\u{202e}'));
        assert_eq!(
            job.text,
            aemu_core::sanitize_text("<a\u{1b}[31m x=\"\u{202e}\">")
        );
        assert!(job.sections.len() > 1);
        let colours: Vec<_> = job.sections.iter().map(|s| s.format.color).collect();
        assert!(colours.contains(&role_color(Role::Tag, &DARK, DARK.text)));
    }

    /// WCAG contrast of two colours.
    fn contrast(a: egui::Color32, b: egui::Color32) -> f64 {
        let lum = |c: egui::Color32| {
            let f = |v: u8| {
                let v = f64::from(v) / 255.0;
                if v <= 0.03928 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
        };
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    #[test]
    fn every_colour_is_readable_in_light_and_dark() {
        for p in [DARK, LIGHT] {
            for role in Role::ALL {
                let c = role_color(role, &p, p.text);
                for bg in [p.bg, p.surface, p.code] {
                    assert!(contrast(c, bg) >= 4.5, "{role:?} {c:?} on {bg:?}");
                }
            }
        }
    }
}
