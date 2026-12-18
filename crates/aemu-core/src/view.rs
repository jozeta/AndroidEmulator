//! What the file viewer makes of a file's bytes. The file comes from the
//! guest and is attacker-controlled: it is only ever turned into plain text
//! (control and direction characters made visible or dropped), XML is read
//! without expanding entities or DTDs, and every pass is bounded in size and
//! depth.

use aemu_adb::sanitize_line;

/// How a file is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewKind {
    Text,
    Hex,
    Xml,
    Json,
    /// An Android `shared_prefs` file (XML whose root is `<map>`).
    Prefs,
    Sqlite,
    /// Android's compiled XML (`AXML`); shown as hex.
    BinaryXml,
}

/// The input of [`pretty_json`] and [`pretty_xml`] is at most this long.
pub const MAX_PRETTY_INPUT: usize = 16 * 1024 * 1024;
/// ...at most this deep...
pub const MAX_PRETTY_DEPTH: usize = 128;
/// ...and the output at most this long (indentation of deep text grows).
pub const MAX_PRETTY_OUTPUT: usize = 32 * 1024 * 1024;
/// Most preference rows read; the rest is left out.
pub const MAX_PREF_ROWS: usize = 5000;
/// Longest preference value kept, in characters (then `…`).
pub const MAX_PREF_VALUE: usize = 4000;

/// A file that couldn't be read as what it looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewError(pub String);

impl std::fmt::Display for ViewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ViewError {}

/// One shared preference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefEntry {
    pub name: String,
    pub kind: &'static str,
    pub value: String,
}

/// One row of a hex dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HexRow {
    pub offset: usize,
    pub hex: String,
    pub ascii: String,
}

/// Bytes of a file looked at to tell text from binary.
const SNIFF_BYTES: usize = 8 * 1024;
/// Bytes of a file looked at for the root element.
const ROOT_SNIFF_BYTES: usize = 64 * 1024;
/// Bytes shown per hex row.
const HEX_WIDTH: usize = 16;

/// Whether `bytes` is UTF-8, allowing a character cut off at the end (the
/// read stops at a byte count, not at a character).
fn is_utf8(bytes: &[u8]) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

/// The bytes without leading white space and byte order mark.
fn trim_start(bytes: &[u8]) -> &[u8] {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let n = bytes.iter().take_while(|b| b.is_ascii_whitespace()).count();
    &bytes[n..]
}

/// The name of the first element of an XML text, if one can be read.
fn root_name(text: &str) -> Option<String> {
    let mut reader = quick_xml::Reader::from_str(text);
    loop {
        match reader.read_event().ok()? {
            quick_xml::events::Event::Start(e) | quick_xml::events::Event::Empty(e) => {
                return Some(e.name().as_ref().to_owned());
            }
            quick_xml::events::Event::Eof => return None,
            _ => {}
        }
    }
}

/// How `bytes` of the file at `path` are best shown.
pub fn detect(path: &str, bytes: &[u8]) -> ViewKind {
    if bytes.starts_with(b"SQLite format 3\0") {
        return ViewKind::Sqlite;
    }
    if bytes.starts_with(&[0x03, 0x00, 0x08, 0x00]) {
        return ViewKind::BinaryXml;
    }
    if bytes[..bytes.len().min(SNIFF_BYTES)].contains(&0) || !is_utf8(bytes) {
        return ViewKind::Hex;
    }
    let lower = path.to_ascii_lowercase();
    let first = trim_start(bytes).first().copied();
    if lower.ends_with(".xml") || first == Some(b'<') {
        let head = &bytes[..bytes.len().min(ROOT_SNIFF_BYTES)];
        let head = match std::str::from_utf8(head) {
            Ok(t) => t,
            Err(e) => std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or(""),
        };
        return if root_name(head).as_deref() == Some("map") {
            ViewKind::Prefs
        } else {
            ViewKind::Xml
        };
    }
    if lower.ends_with(".json") || matches!(first, Some(b'{' | b'[')) {
        return ViewKind::Json;
    }
    ViewKind::Text
}

/// `text` indented by [`pretty_json`] only when it is JSON: it starts with
/// `{` or `[` and parses. `None` otherwise (show the text as it is), since
/// the indenter would join the lines of other text.
pub fn pretty_json_checked(text: &str) -> Option<String> {
    if !matches!(text.trim_start().as_bytes().first(), Some(b'{' | b'[')) {
        return None;
    }
    // A raw control character inside a string (strict JSON wants it
    // escaped) still counts: it is checked as a space.
    let checked: std::borrow::Cow<'_, str> = if text.chars().any(char::is_control) {
        text.chars()
            .map(|c| {
                if c.is_control() && !matches!(c, '\t' | '\n' | '\r') {
                    ' '
                } else {
                    c
                }
            })
            .collect::<String>()
            .into()
    } else {
        text.into()
    };
    serde_json::from_str::<serde::de::IgnoredAny>(&checked).ok()?;
    pretty_json(text)
}

/// `text` (JSON) indented with two spaces, in one pass that knows strings
/// and escapes but not JSON's grammar. `None` when the brackets don't match,
/// a string is left open, or the text is too large, too deep or would grow
/// too much.
pub fn pretty_json(text: &str) -> Option<String> {
    if text.len() > MAX_PRETTY_INPUT {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() + bytes.len() / 4);
    let mut open: Vec<u8> = Vec::new();
    let (mut in_string, mut escaped) = (false, false);
    // An opening bracket was just written: an immediate closer keeps the
    // pair together (`{}`), anything else starts the indented block.
    let mut just_opened = false;
    let newline = |out: &mut Vec<u8>, depth: usize| {
        out.push(b'\n');
        out.resize(out.len() + depth * 2, b' ');
    };
    for &b in bytes {
        if out.len() > MAX_PRETTY_OUTPUT {
            return None;
        }
        if in_string {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        match b {
            b'{' | b'[' => {
                if just_opened {
                    newline(&mut out, open.len());
                }
                if open.len() >= MAX_PRETTY_DEPTH {
                    return None;
                }
                open.push(if b == b'{' { b'}' } else { b']' });
                out.push(b);
                just_opened = true;
            }
            b'}' | b']' => {
                if open.pop() != Some(b) {
                    return None;
                }
                if !just_opened {
                    newline(&mut out, open.len());
                }
                out.push(b);
                just_opened = false;
            }
            _ => {
                if just_opened {
                    newline(&mut out, open.len());
                    just_opened = false;
                }
                match b {
                    b',' => {
                        out.push(b',');
                        newline(&mut out, open.len());
                    }
                    b':' => out.extend_from_slice(b": "),
                    b'"' => {
                        in_string = true;
                        out.push(b);
                    }
                    _ => out.push(b),
                }
            }
        }
    }
    if in_string || !open.is_empty() || out.is_empty() {
        return None;
    }
    String::from_utf8(out).ok()
}

/// `text` (JSON) with every space outside strings removed. `None` when it
/// isn't JSON (as [`pretty_json_checked`] reads it) or is over
/// [`MAX_PRETTY_INPUT`].
pub fn minify_json(text: &str) -> Option<String> {
    if text.len() > MAX_PRETTY_INPUT
        || !matches!(text.trim_start().as_bytes().first(), Some(b'{' | b'['))
    {
        return None;
    }
    let checked: String = text
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\t' | '\n' | '\r') {
                ' '
            } else {
                c
            }
        })
        .collect();
    serde_json::from_str::<serde::de::IgnoredAny>(&checked).ok()?;
    let mut out = String::with_capacity(text.len());
    let (mut in_string, mut escaped) = (false, false);
    for c in text.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
        } else if matches!(c, ' ' | '\t' | '\n' | '\r') {
            continue;
        }
        out.push(c);
    }
    Some(out)
}

/// `text` (XML) with the whitespace-only text between tags dropped;
/// comments, CDATA and other text are kept as they are. `None` for text
/// that isn't well-formed XML, or is too large or deep. A DOCTYPE is
/// dropped, as [`pretty_xml`] does.
pub fn minify_xml(text: &str) -> Option<String> {
    use quick_xml::events::Event;
    if text.len() > MAX_PRETTY_INPUT {
        return None;
    }
    let mut reader = quick_xml::Reader::from_str(text);
    let mut writer = quick_xml::Writer::new(Vec::new());
    let mut depth = 0usize;
    let mut seen_root = false;
    let mut after_ref = false;
    loop {
        let event = reader.read_event().ok()?;
        let this_is_ref = matches!(event, Event::GeneralRef(_));
        match &event {
            Event::Eof => break,
            Event::DocType(_) => continue,
            Event::Text(t) if !after_ref && t.xml10_content().trim().is_empty() => continue,
            Event::Start(_) => {
                depth += 1;
                seen_root = true;
                if depth > MAX_PRETTY_DEPTH {
                    return None;
                }
            }
            Event::Empty(_) => seen_root = true,
            Event::End(_) => depth = depth.checked_sub(1)?,
            _ => {}
        }
        writer.write_event(event).ok()?;
        after_ref = this_is_ref;
        if writer.get_ref().len() > MAX_PRETTY_OUTPUT {
            return None;
        }
    }
    if depth != 0 || !seen_root {
        return None;
    }
    String::from_utf8(writer.into_inner()).ok()
}

/// `text` (XML) indented with two spaces. A DOCTYPE is dropped, entity
/// references other than the predefined ones are kept as the text they are
/// (never expanded). `None` for text that isn't well-formed XML, or is too
/// large or deep.
pub fn pretty_xml(text: &str) -> Option<String> {
    use quick_xml::events::Event;
    if text.len() > MAX_PRETTY_INPUT {
        return None;
    }
    let mut reader = quick_xml::Reader::from_str(text);
    let mut writer = quick_xml::Writer::new_with_indent(Vec::new(), b' ', 2);
    let mut depth = 0usize;
    let mut seen_root = false;
    let mut after_ref = false;
    loop {
        let event = reader.read_event().ok()?;
        let this_is_ref = matches!(event, Event::GeneralRef(_));
        match &event {
            Event::Eof => break,
            Event::DocType(_) => continue,
            // Layout between elements; text next to a reference keeps its
            // spaces (`trim_text` would eat them).
            Event::Text(t) if !after_ref && t.xml10_content().trim().is_empty() => continue,
            Event::Start(_) => {
                depth += 1;
                seen_root = true;
                if depth > MAX_PRETTY_DEPTH {
                    return None;
                }
            }
            Event::Empty(_) => seen_root = true,
            Event::End(_) => depth = depth.checked_sub(1)?,
            _ => {}
        }
        writer.write_event(event).ok()?;
        after_ref = this_is_ref;
        if writer.get_ref().len() > MAX_PRETTY_OUTPUT {
            return None;
        }
    }
    if depth != 0 || !seen_root {
        return None;
    }
    String::from_utf8(writer.into_inner()).ok()
}

fn clip(mut s: String) -> String {
    if s.chars().count() > MAX_PREF_VALUE {
        s = s.chars().take(MAX_PREF_VALUE).collect();
        s.push('…');
    }
    s
}

fn pref_kind(name: &str) -> Option<&'static str> {
    Some(match name {
        "string" => "string",
        "int" => "int",
        "long" => "long",
        "float" => "float",
        "boolean" => "boolean",
        "set" => "set",
        _ => return None,
    })
}

/// The `name` and `value` attributes of an element.
fn name_and_value(e: &quick_xml::events::BytesStart<'_>) -> (String, Option<String>) {
    let (mut name, mut value) = (String::new(), None);
    for a in e.attributes().flatten() {
        let v = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_or_else(|_| a.value.to_string(), std::borrow::Cow::into_owned);
        match a.key.as_ref() {
            "name" => name = v,
            "value" => value = Some(v),
            _ => {}
        }
    }
    (name, value)
}

/// What a reference in text stands for: a character, one of the five
/// predefined entities, or (for anything else, such as an entity a DOCTYPE
/// declared) the reference itself.
fn reference_text(r: &quick_xml::events::BytesRef<'_>) -> String {
    if let Ok(Some(c)) = r.resolve_char_ref() {
        return c.to_string();
    }
    match r.as_ref() {
        "lt" => "<".into(),
        "gt" => ">".into(),
        "amp" => "&".into(),
        "quot" => "\"".into(),
        "apos" => "'".into(),
        other => format!("&{other};"),
    }
}

/// The state of reading a `shared_prefs` file.
#[derive(Default)]
struct PrefReader {
    rows: Vec<PrefEntry>,
    /// The entry whose text or items are being read.
    current: Option<PrefEntry>,
    /// Its text so far (or the text of the set item being read).
    buf: String,
    items: Vec<String>,
    in_item: bool,
    /// Open elements; the root `<map>` is 0.
    depth: usize,
    saw_root: bool,
}

impl PrefReader {
    fn room(&self) -> bool {
        self.current.is_some() && self.buf.len() <= MAX_PREF_VALUE * 4
    }

    fn open(&mut self, e: &quick_xml::events::BytesStart<'_>) -> Result<(), ViewError> {
        let name = e.name();
        let local = name.as_ref();
        match self.depth {
            0 => {
                if local != "map" {
                    return Err(ViewError(
                        "Not a preferences file: the root isn't <map>".into(),
                    ));
                }
                self.saw_root = true;
            }
            1 => {
                if self.rows.len() < MAX_PREF_ROWS
                    && let Some(kind) = pref_kind(local)
                {
                    let (name, value) = name_and_value(e);
                    self.current = Some(PrefEntry {
                        name,
                        kind,
                        value: value.map(clip).unwrap_or_default(),
                    });
                    self.buf.clear();
                    self.items.clear();
                }
            }
            2 if local == "string" && self.current.is_some() => {
                self.in_item = true;
                self.buf.clear();
            }
            _ => {}
        }
        self.depth += 1;
        Ok(())
    }

    /// An element ended (its own depth, the root being 0, is the new `depth`).
    fn close(&mut self) -> Result<(), ViewError> {
        self.depth = self
            .depth
            .checked_sub(1)
            .ok_or_else(|| ViewError("Not a preferences file: unbalanced".into()))?;
        if self.depth == 2 && self.in_item {
            self.in_item = false;
            self.items
                .push(sanitize_line(&std::mem::take(&mut self.buf), false));
        } else if self.depth == 1
            && let Some(mut entry) = self.current.take()
        {
            // Names and values come from the device: no line breaks, tabs,
            // escapes or direction marks can get through to a row or a copy.
            if entry.kind == "set" {
                entry.value = clip(self.items.join(", "));
            } else if entry.value.is_empty() {
                entry.value = clip(sanitize_line(&std::mem::take(&mut self.buf), false));
            } else {
                entry.value = clip(sanitize_line(&entry.value, false));
            }
            entry.name = sanitize_line(&entry.name, false);
            self.rows.push(entry);
        }
        Ok(())
    }
}

/// The preferences in a `shared_prefs` file: at most [`MAX_PREF_ROWS`], each
/// value cut at [`MAX_PREF_VALUE`] characters. A set shows its items joined
/// by `, `.
pub fn parse_shared_prefs(text: &str) -> Result<Vec<PrefEntry>, ViewError> {
    parse_prefs(text, false).map(|(rows, _)| rows)
}

/// Like [`parse_shared_prefs`] for a file that may be cut short (the viewer
/// reads only the start of a big file): the complete entries before the cut,
/// and whether the file was cut.
pub fn parse_shared_prefs_partial(text: &str) -> Result<(Vec<PrefEntry>, bool), ViewError> {
    parse_prefs(text, true)
}

fn parse_prefs(text: &str, partial: bool) -> Result<(Vec<PrefEntry>, bool), ViewError> {
    use quick_xml::events::Event;
    if text.len() > MAX_PRETTY_INPUT {
        return Err(ViewError("Not a preferences file: too large".into()));
    }
    let mut reader = quick_xml::Reader::from_str(text);
    let mut p = PrefReader::default();
    let mut cut = false;
    loop {
        let event = match reader.read_event() {
            Ok(e) => e,
            Err(_) if partial && p.saw_root => {
                cut = true;
                break;
            }
            Err(e) => return Err(ViewError(format!("Couldn't read the XML: {e}"))),
        };
        match event {
            Event::Start(e) => p.open(&e)?,
            Event::Empty(e) => {
                p.open(&e)?;
                p.close()?;
            }
            Event::End(_) => p.close()?,
            Event::Text(t) if p.room() => p.buf.push_str(&t.xml10_content()),
            Event::CData(t) if p.room() => p.buf.push_str(&t.xml10_content()),
            Event::GeneralRef(r) if p.room() => p.buf.push_str(&reference_text(&r)),
            Event::Eof => break,
            _ => {}
        }
    }
    if !p.saw_root {
        return Err(ViewError(
            "Not a preferences file: the file ends early".into(),
        ));
    }
    if p.depth != 0 {
        if !partial {
            return Err(ViewError(
                "Not a preferences file: the file ends early".into(),
            ));
        }
        cut = true;
    }
    Ok((p.rows, cut))
}

/// The start of `text`, up to its `n`th line (without that line's end).
pub fn first_lines(text: &str, n: usize) -> &str {
    if n == 0 {
        return "";
    }
    match text.match_indices('\n').nth(n - 1) {
        Some((i, _)) => &text[..i],
        None => text,
    }
}

/// Up to `rows` rows of a hex dump starting at byte `offset` (rounded down to
/// a row). Bytes that aren't printable ASCII show as `.`; a short last row is
/// padded so the text lines up.
pub fn hex_rows(bytes: &[u8], offset: usize, rows: usize) -> Vec<HexRow> {
    let start = offset - offset % HEX_WIDTH;
    bytes
        .chunks(HEX_WIDTH)
        .enumerate()
        .skip(start / HEX_WIDTH)
        .take(rows)
        .map(|(n, chunk)| {
            let mut hex = chunk
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let full = HEX_WIDTH * 3 - 1;
            hex.extend(std::iter::repeat_n(' ', full - hex.len()));
            let ascii = chunk
                .iter()
                .map(|&b| {
                    if (0x20..0x7f).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            HexRow {
                offset: n * HEX_WIDTH,
                hex,
                ascii,
            }
        })
        .collect()
}

/// `bytes` as text that is safe to draw: invalid UTF-8 shows as `�`, control
/// and direction characters become visible or are dropped, and a very long
/// line is cut (see [`aemu_adb::sanitize_line`]). Tabs and line breaks stay.
pub fn plain_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    for (n, line) in text.split('\n').enumerate() {
        if n > 0 {
            out.push('\n');
        }
        // A carriage return before the line break is part of the break.
        out.push_str(&sanitize_line(
            line.strip_suffix('\r').unwrap_or(line),
            true,
        ));
    }
    out
}

/// The SHA-256 of `bytes` in lower-case hex (the inspector's binary body
/// facts).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The lines of `text`, at most `max` of them.
pub fn plain_lines(text: &str, max: usize) -> Vec<String> {
    text.split('\n').take(max).map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SQLITE: &[u8] = b"SQLite format 3\0\x10\x00";

    #[test]
    fn sha256_hex_is_lower_case_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn detect_covers_every_kind() {
        assert_eq!(detect("/a/b.db", SQLITE), ViewKind::Sqlite);
        assert_eq!(
            detect("/a/AndroidManifest.xml", b"\x03\x00\x08\x00rest"),
            ViewKind::BinaryXml
        );
        assert_eq!(
            detect("/a/b.xml", b"<?xml version='1.0'?><a/>"),
            ViewKind::Xml
        );
        assert_eq!(detect("/a/layout", b"<LinearLayout/>"), ViewKind::Xml);
        assert_eq!(detect("/a/b.xml", b"not really xml"), ViewKind::Xml);
        assert_eq!(detect("/a/b.json", b"plain"), ViewKind::Json);
        assert_eq!(detect("/a/b", b"  {\"a\":1}"), ViewKind::Json);
        assert_eq!(detect("/a/b", b"[1,2]"), ViewKind::Json);
        let prefs = b"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n<int name=\"a\" value=\"1\" />\n</map>";
        assert_eq!(
            detect("/data/data/x/shared_prefs/p.xml", prefs),
            ViewKind::Prefs
        );
        assert_eq!(detect("/a/notes.txt", b"hello\nworld\n"), ViewKind::Text);
        assert_eq!(detect("/a/b.bin", &[0x89, b'P', 0xff, 0xfe]), ViewKind::Hex);
        // Valid UTF-8 with a NUL in the first 8 KiB is binary.
        assert_eq!(detect("/a/t", b"abc\0def"), ViewKind::Hex);
        assert_eq!(detect("/a/t.xml", b"<a>\0</a>"), ViewKind::Hex);
        // Empty and one-byte files.
        assert_eq!(detect("/a/empty", b""), ViewKind::Text);
        assert_eq!(detect("/a/one", b"x"), ViewKind::Text);
        assert_eq!(detect("/a/one", &[0]), ViewKind::Hex);
        assert_eq!(detect("/a/one", &[0xff]), ViewKind::Hex);
        // A NUL after the first 8 KiB doesn't make it binary.
        let mut late = vec![b'a'; 9000];
        late[8500] = 0;
        assert_eq!(detect("/a/late", &late), ViewKind::Text);
        // A multi-byte character cut by the read cap is still text.
        let mut cut = b"abc".to_vec();
        cut.extend_from_slice(&"é".as_bytes()[..1]);
        assert_eq!(detect("/a/cut", &cut), ViewKind::Text);
    }

    #[test]
    fn json_reindent_is_string_aware() {
        let out = pretty_json(r#"{"a":"x,}{[","b":[1,2]}"#).expect("valid");
        assert_eq!(
            out,
            "{\n  \"a\": \"x,}{[\",\n  \"b\": [\n    1,\n    2\n  ]\n}"
        );
        let esc = pretty_json(r#"{"a":"q\"}","b":{}, "c":[]}"#).expect("valid");
        assert!(esc.contains(r#""q\"}""#), "{esc}");
        assert!(
            esc.contains("\"b\": {}") && esc.contains("\"c\": []"),
            "{esc}"
        );
    }

    #[test]
    fn json_with_unbalanced_brackets_returns_none() {
        for bad in [
            "{\"a\":1",
            "[1,2]]",
            "}",
            "{\"a\":[1}",
            "[\"unterminated]",
            "",
        ] {
            assert_eq!(pretty_json(bad), None, "{bad}");
        }
    }

    #[test]
    fn minify_json() {
        assert_eq!(
            super::minify_json("{\n  \"a\": [1, 2]\n}").as_deref(),
            Some("{\"a\":[1,2]}")
        );
        // Spaces inside strings stay.
        assert_eq!(
            super::minify_json("[ \"a  b\\\" c\" ]").as_deref(),
            Some("[\"a  b\\\" c\"]")
        );
        assert_eq!(super::minify_json("{\"a\":"), None);
        assert_eq!(super::minify_json("not json"), None);
        assert_eq!(super::minify_json(&" ".repeat(MAX_PRETTY_INPUT + 1)), None);
    }

    #[test]
    fn minify_xml_keeps_text_and_comments() {
        let x = "<a>\n  <!-- note -->\n  <b>hi there</b>\n  <c><![CDATA[ x ]]></c>\n  <d/>\n</a>";
        assert_eq!(
            super::minify_xml(x).as_deref(),
            Some("<a><!-- note --><b>hi there</b><c><![CDATA[ x ]]></c><d/></a>")
        );
        assert_eq!(super::minify_xml("<a><b></a>"), None);
        assert_eq!(super::minify_xml("plain"), None);
    }

    #[test]
    fn json_reindent_is_bounded() {
        let deep = format!("{}{}", "[".repeat(300), "]".repeat(300));
        assert_eq!(pretty_json(&deep), None);
        // Output that would explode: deep nesting with many commas.
        let mut wide = "[".repeat(100);
        wide.push_str(&"1,".repeat(2_000_000));
        wide.push('1');
        wide.push_str(&"]".repeat(100));
        assert_eq!(pretty_json(&wide), None);
        assert_eq!(pretty_json(&" ".repeat(MAX_PRETTY_INPUT + 1)), None);
    }

    #[test]
    fn json_reindent_handles_a_10_mib_single_line_in_one_pass() {
        let mut s = String::from("[");
        while s.len() < 10 * 1024 * 1024 {
            s.push_str("{\"k\":\"v\"},");
        }
        s.push_str("{}]");
        let t = std::time::Instant::now();
        let out = pretty_json(&s).expect("valid");
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        assert!(out.lines().count() > 100_000);
    }

    #[test]
    fn xml_pretty_print_roundtrips_text_and_attributes() {
        let out = pretty_xml(r#"<a x="1&amp;2"><b y='q'>hi &lt; there</b><c/></a>"#).expect("xml");
        assert_eq!(
            out,
            "<a x=\"1&amp;2\">\n  <b y='q'>hi &lt; there</b>\n  <c/>\n</a>"
        );
        assert_eq!(pretty_xml("<a><b></a>"), None);
        assert_eq!(pretty_xml("not xml <"), None);
    }

    #[test]
    fn xml_with_a_doctype_entity_does_not_expand() {
        let src = r#"<!DOCTYPE x [<!ENTITY a "boom">]><x>&a;</x>"#;
        match pretty_xml(src) {
            None => {}
            Some(out) => {
                assert!(!out.contains("boom"), "{out}");
                assert!(out.contains("&a;"), "{out}");
            }
        }
        let prefs = r#"<!DOCTYPE m [<!ENTITY a "boom">]><map><string name="n">&a;</string></map>"#;
        if let Ok(rows) = parse_shared_prefs(prefs) {
            assert!(rows.iter().all(|r| !r.value.contains("boom")), "{rows:?}");
        }
    }

    #[test]
    fn xml_nesting_is_bounded() {
        let deep = format!("{}{}", "<a>".repeat(500), "</a>".repeat(500));
        assert_eq!(pretty_xml(&deep), None);
    }

    #[test]
    fn prefs_parse_all_types() {
        let src = r#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <string name="s">hello &amp; bye</string>
    <int name="i" value="42" />
    <long name="l" value="9000000000" />
    <float name="f" value="1.5" />
    <boolean name="b" value="true" />
    <set name="set">
        <string>one</string>
        <string>two</string>
    </set>
    <string name="empty"></string>
</map>"#;
        let rows = parse_shared_prefs(src).expect("prefs");
        let got: Vec<(&str, &str, &str)> = rows
            .iter()
            .map(|r| (r.name.as_str(), r.kind, r.value.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("s", "string", "hello & bye"),
                ("i", "int", "42"),
                ("l", "long", "9000000000"),
                ("f", "float", "1.5"),
                ("b", "boolean", "true"),
                ("set", "set", "one, two"),
                ("empty", "string", ""),
            ]
        );
        assert!(parse_shared_prefs("<other/>").is_err());
        assert!(parse_shared_prefs("<map><int name=\"a\"").is_err());
    }

    #[test]
    fn prefs_caps_rows_and_value_length() {
        let mut src = String::from("<map>");
        for n in 0..(MAX_PREF_ROWS + 10) {
            src.push_str(&format!("<int name=\"n{n}\" value=\"{n}\"/>"));
        }
        src.push_str("</map>");
        assert_eq!(
            parse_shared_prefs(&src).expect("prefs").len(),
            MAX_PREF_ROWS
        );
        let long = "x".repeat(MAX_PREF_VALUE * 3);
        let rows = parse_shared_prefs(&format!("<map><string name=\"a\">{long}</string></map>"))
            .expect("prefs");
        assert_eq!(rows[0].value.chars().count(), MAX_PREF_VALUE + 1);
        assert!(rows[0].value.ends_with('…'));
    }

    #[test]
    fn hex_rows_format_and_dot_nonprintables() {
        let mut data = b"Hello, world!\x00\xff\n".to_vec();
        data.extend_from_slice(b"AB");
        let rows = hex_rows(&data, 0, 10);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].offset, 0);
        assert_eq!(
            rows[0].hex,
            "48 65 6c 6c 6f 2c 20 77 6f 72 6c 64 21 00 ff 0a"
        );
        assert_eq!(rows[0].ascii, "Hello, world!...");
        assert_eq!(rows[1].offset, 16);
        // A short last row is padded so the text lines up.
        assert_eq!(rows[1].hex.len(), rows[0].hex.len());
        assert!(rows[1].hex.starts_with("41 42   "));
        assert_eq!(rows[1].ascii, "AB");
        assert_eq!(hex_rows(&data, 16, 1).len(), 1);
        assert_eq!(hex_rows(&data, 16, 1)[0].offset, 16);
        assert!(hex_rows(&data, 1000, 5).is_empty());
        assert!(hex_rows(&[], 0, 5).is_empty());
    }

    #[test]
    fn invalid_utf8_is_shown_lossy_and_sanitized_not_panicking() {
        let bytes = b"ok\xff\xfe\x1b[31m\xe2\x80\xaeevil\r\nline2\n\n";
        let text = plain_text(bytes);
        assert!(text.starts_with("ok\u{fffd}\u{fffd}\u{241b}[31m"), "{text}");
        assert!(!text.contains('\u{202e}') && !text.contains('\u{1b}'));
        let lines = plain_lines(&text, 100);
        assert_eq!(lines.last().map(String::as_str), Some(""));
        assert_eq!(plain_lines("a\nb\nc", 2).len(), 2);
        assert!(plain_text(&[0xff; 100]).chars().all(|c| c == '\u{fffd}'));
    }

    #[test]
    fn prefs_text_is_sanitized_so_it_cannot_forge_rows_or_columns() {
        let src = "<map><string name=\"a&#10;b&#9;c&#x202E;d&#27;e\">v&#10;x&#9;y&#x202E;z&#27;</string>\
<set name=\"s\"><string>i&#10;j&#x202E;</string></set></map>";
        let rows = parse_shared_prefs(src).expect("prefs");
        let all = format!(
            "{}|{}|{}|{}",
            rows[0].name, rows[0].value, rows[1].name, rows[1].value
        );
        for bad in ['\n', '\t', '\u{202e}', '\u{1b}'] {
            assert!(!all.contains(bad), "{bad:?} in {all:?}");
        }
        assert_eq!(rows[0].name, "a\u{240a}b\u{2409}cd\u{241b}e");
        assert_eq!(rows[0].value, "v\u{240a}x\u{2409}yz\u{241b}");
        assert_eq!(rows[1].value, "i\u{240a}j");
    }

    #[test]
    fn a_cut_prefs_file_gives_the_complete_rows_and_says_it_is_cut() {
        let src = "<map><int name=\"a\" value=\"1\"/><string name=\"b\">two</string><string name=\"c\">thr";
        assert!(parse_shared_prefs(src).is_err());
        let (rows, cut) = parse_shared_prefs_partial(src).expect("partial");
        assert!(cut);
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        let (rows, cut) =
            parse_shared_prefs_partial("<map><int name=\"a\" value=\"1\"/></map>").expect("whole");
        assert!(!cut);
        assert_eq!(rows.len(), 1);
        assert!(parse_shared_prefs_partial("<other/>").is_err());
    }

    #[test]
    fn first_lines_stops_at_the_nth_line() {
        assert_eq!(first_lines("a\nb\nc\nd", 2), "a\nb");
        assert_eq!(first_lines("a\nb", 5), "a\nb");
        assert_eq!(first_lines("", 3), "");
    }
}
