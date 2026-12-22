//! The smali lexer: one line at a time, with no recursion. It strips
//! comments, splits a line into its words and comma-separated operands
//! (quotes, backticks and nesting respected), and reads the pieces the
//! printer writes: registers, labels, numbers, string and char literals,
//! type descriptors, member references and prototypes, undoing the
//! printer's escapes. Every function returns a plain error text on bad
//! input; the caller adds the line and column.

use super::{FieldKey, MAX_STRING_LITERAL, MethodKey, ProtoKey, Reg, excerpt};

/// Deepest array dimension a descriptor may have.
const MAX_DIMENSIONS: usize = 255;
/// Deepest nesting of `{` and `(` in one operand list.
const MAX_NESTING: usize = 64;

/// What the scanner is inside.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Double,
    Single,
    Tick,
}

/// Whether a quote may open after `prev` (a literal starts a token).
fn opens_after(prev: Option<char>) -> bool {
    match prev {
        None => true,
        Some(c) => c.is_whitespace() || matches!(c, ',' | '{' | '(' | '='),
    }
}

/// The line without its comment (a `#` that starts a token outside quotes
/// and backticks) and without trailing whitespace.
pub(super) fn strip_comment(line: &str) -> &str {
    let mut q = Quote::None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for (i, c) in line.char_indices() {
        match q {
            Quote::None => match c {
                '#' if prev.is_none_or(char::is_whitespace) => {
                    return line.get(..i).unwrap_or_default().trim_end();
                }
                '"' if opens_after(prev) => q = Quote::Double,
                '\'' if opens_after(prev) => q = Quote::Single,
                '`' => q = Quote::Tick,
                _ => {}
            },
            Quote::Double | Quote::Single => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if (q == Quote::Double && c == '"') || (q == Quote::Single && c == '\'') {
                    q = Quote::None;
                }
            }
            Quote::Tick => {
                if c == '`' {
                    q = Quote::None;
                }
            }
        }
        prev = Some(c);
    }
    line.trim_end()
}

/// A piece of a line and the byte it starts at in the line.
pub(super) type Piece<'a> = (usize, &'a str);

/// `s` (starting at byte `base` of its line) split at top-level commas,
/// each piece trimmed. Commas inside quotes, backticks, `{}` and `()` don't
/// split. Errors on an unclosed quote or bracket, or a stray closing one.
pub(super) fn split_operands<'s>(
    s: &'s str,
    base: usize,
) -> Result<Vec<Piece<'s>>, (usize, String)> {
    let mut out = Vec::new();
    if s.trim().is_empty() {
        return Ok(out);
    }
    let mut q = Quote::None;
    let mut escaped = false;
    let mut depth: Vec<char> = Vec::new();
    let mut start = 0usize;
    let mut prev: Option<char> = None;
    let push = |out: &mut Vec<Piece<'s>>, from: usize, to: usize| -> Result<(), (usize, String)> {
        let raw = s.get(from..to).unwrap_or_default();
        let lead = raw.len() - raw.trim_start().len();
        let piece = raw.trim();
        if piece.is_empty() {
            return Err((base + from, "An operand is missing".to_string()));
        }
        out.push((base + from + lead, piece));
        Ok(())
    };
    for (i, c) in s.char_indices() {
        match q {
            Quote::None => match c {
                '"' if opens_after(prev) => q = Quote::Double,
                '\'' if opens_after(prev) => q = Quote::Single,
                '`' => q = Quote::Tick,
                '{' | '(' => {
                    if depth.len() >= MAX_NESTING {
                        return Err((base + i, "Too deeply nested".to_string()));
                    }
                    depth.push(if c == '{' { '}' } else { ')' });
                }
                '}' | ')' => {
                    if depth.pop() != Some(c) {
                        return Err((base + i, format!("Unexpected {c}")));
                    }
                }
                ',' if depth.is_empty() => {
                    push(&mut out, start, i)?;
                    start = i + 1;
                }
                _ => {}
            },
            Quote::Double | Quote::Single => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if (q == Quote::Double && c == '"') || (q == Quote::Single && c == '\'') {
                    q = Quote::None;
                }
            }
            Quote::Tick => {
                if c == '`' {
                    q = Quote::None;
                }
            }
        }
        prev = Some(c);
    }
    match q {
        Quote::Double => return Err((base + start, "A string isn't closed".to_string())),
        Quote::Single => return Err((base + start, "A character isn't closed".to_string())),
        Quote::Tick => return Err((base + start, "A ` isn't closed".to_string())),
        Quote::None => {}
    }
    if let Some(close) = depth.last() {
        return Err((base + start, format!("A {close} is missing")));
    }
    push(&mut out, start, s.len())?;
    Ok(out)
}

/// `s` split at whitespace outside backticks and quotes: the words and the
/// byte each starts at (from `base`).
pub(super) fn split_words(s: &str, base: usize) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut q = Quote::None;
    let mut escaped = false;
    let mut start: Option<usize> = None;
    let mut prev: Option<char> = None;
    for (i, c) in s.char_indices() {
        if q == Quote::None && c.is_whitespace() {
            if let Some(st) = start.take() {
                out.push((base + st, s.get(st..i).unwrap_or_default()));
            }
            prev = Some(c);
            continue;
        }
        if start.is_none() {
            start = Some(i);
        }
        match q {
            Quote::None => match c {
                '"' if opens_after(prev) => q = Quote::Double,
                '`' => q = Quote::Tick,
                _ => {}
            },
            Quote::Double | Quote::Single => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    q = Quote::None;
                }
            }
            Quote::Tick => {
                if c == '`' {
                    q = Quote::None;
                }
            }
        }
        prev = Some(c);
    }
    if let Some(st) = start {
        out.push((base + st, s.get(st..).unwrap_or_default()));
    }
    out
}

/// The byte where `needle` first occurs in `s` outside quotes and
/// backticks.
pub(super) fn find_top(s: &str, needle: &str) -> Option<usize> {
    let mut q = Quote::None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for (i, c) in s.char_indices() {
        match q {
            Quote::None => {
                if s.get(i..).is_some_and(|rest| rest.starts_with(needle)) {
                    return Some(i);
                }
                match c {
                    '"' if opens_after(prev) => q = Quote::Double,
                    '\'' if opens_after(prev) => q = Quote::Single,
                    '`' => q = Quote::Tick,
                    _ => {}
                }
            }
            Quote::Double | Quote::Single => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if (q == Quote::Double && c == '"') || (q == Quote::Single && c == '\'') {
                    q = Quote::None;
                }
            }
            Quote::Tick => {
                if c == '`' {
                    q = Quote::None;
                }
            }
        }
        prev = Some(c);
    }
    None
}

// ---- Registers, labels ----

/// `v12` or `p0`.
pub(super) fn reg(s: &str) -> Result<Reg, String> {
    let bad = || format!("{} isn't a register", excerpt(s));
    let (kind, digits) = match s.split_at_checked(1) {
        Some(("v", d)) => ('v', d),
        Some(("p", d)) => ('p', d),
        _ => return Err(bad()),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.len() > 6 {
        return Err(bad());
    }
    let n: u32 = digits.parse().map_err(|_| bad())?;
    if n > super::MAX_ASM_REGISTERS {
        return Err(format!(
            "{} is past the last register there can be",
            excerpt(s)
        ));
    }
    Ok(if kind == 'v' { Reg::V(n) } else { Reg::P(n) })
}

fn label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'-')
}

/// `:name` → `name`.
pub(super) fn label(s: &str) -> Result<String, String> {
    let name = s
        .strip_prefix(':')
        .ok_or_else(|| format!("{} isn't a label (labels start with :)", excerpt(s)))?;
    if name.is_empty() || !name.bytes().all(label_byte) {
        return Err(format!("{} isn't a label name", excerpt(s)));
    }
    Ok(name.to_string())
}

// ---- Numbers ----

/// A number as written.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Num {
    /// An integer and its suffix (`t`, `s` or `L`), lowercased.
    Int(i128, Option<char>),
    Float(f32),
    Double(f64),
}

/// An integer (`0x1f`, `-0x1`, `12`, with `t`, `s` or `L`) or a
/// floating-point number (`1.5f`, `2.5`, `-Infinity`, `NaN`, `1.0E7`).
pub(super) fn number(s: &str) -> Result<Num, String> {
    let bad = || format!("{} isn't a number", excerpt(s));
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..).unwrap_or_default()),
        Some(b'+') => (false, s.get(1..).unwrap_or_default()),
        _ => (false, s),
    };
    let sign = |v: i128| if neg { -v } else { v };
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        let (digits, suffix) = int_suffix(hex);
        if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(bad());
        }
        let v = u64::from_str_radix(digits, 16).map_err(|_| bad())?;
        return Ok(Num::Int(sign(i128::from(v)), suffix));
    }
    // Floating point.
    let (fp, float) = match body.as_bytes().last() {
        Some(b'f' | b'F') => (body.get(..body.len() - 1).unwrap_or_default(), Some(true)),
        Some(b'd' | b'D') => (body.get(..body.len() - 1).unwrap_or_default(), Some(false)),
        _ => (body, None),
    };
    let named = matches!(fp, "Infinity" | "NaN");
    let decimal_fp = !fp.is_empty()
        && fp.bytes().any(|b| b.is_ascii_digit())
        && fp
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        && fp
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit() || b == b'.');
    let looks_fp = named
        || (decimal_fp && (float.is_some() || fp.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'))));
    if looks_fp {
        if fp.len() > 64 {
            return Err(bad());
        }
        let v: f64 = match fp {
            "Infinity" => f64::INFINITY,
            "NaN" => f64::NAN,
            _ => fp.parse().map_err(|_| bad())?,
        };
        let v = if neg { -v } else { v };
        return Ok(if float == Some(true) {
            let f: f32 = match fp {
                "Infinity" | "NaN" => v as f32,
                _ => {
                    let f: f32 = fp.parse().map_err(|_| bad())?;
                    if neg { -f } else { f }
                }
            };
            Num::Float(f)
        } else {
            Num::Double(v)
        });
    }
    let (digits, suffix) = int_suffix(body);
    if digits.is_empty() || digits.len() > 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return Err(format!("{} has a leading 0; write it in hex", excerpt(s)));
    }
    let v: u64 = digits.parse().map_err(|_| bad())?;
    Ok(Num::Int(sign(i128::from(v)), suffix))
}

fn int_suffix(s: &str) -> (&str, Option<char>) {
    match s.as_bytes().last() {
        Some(b't' | b'T') => (s.get(..s.len() - 1).unwrap_or_default(), Some('t')),
        Some(b's' | b'S') => (s.get(..s.len() - 1).unwrap_or_default(), Some('s')),
        Some(b'l' | b'L') => (s.get(..s.len() - 1).unwrap_or_default(), Some('l')),
        _ => (s, None),
    }
}

// ---- Strings, chars ----

/// Reads one escape after `\` from `chars`, as UTF-16 units into `out`.
fn escape(chars: &mut std::str::Chars<'_>, out: &mut Vec<u16>) -> Result<(), String> {
    let c = chars.next().ok_or("A \\ ends the text")?;
    let unit = match c {
        'n' => 0x0a,
        'r' => 0x0d,
        't' => 0x09,
        'b' => 0x08,
        'f' => 0x0c,
        '0' => 0,
        '\'' | '"' | '\\' => c as u16,
        'u' => {
            let mut v = 0u16;
            for _ in 0..4 {
                let d = chars
                    .next()
                    .and_then(|d| d.to_digit(16))
                    .ok_or("\\u needs four hex digits")?;
                v = (v << 4) | d as u16;
            }
            v
        }
        other => {
            return Err(format!("Unknown escape \\{}", excerpt(&other.to_string())));
        }
    };
    out.push(unit);
    Ok(())
}

/// UTF-16 units as a string; a lone surrogate is refused.
fn from_units(units: &[u16]) -> Result<String, String> {
    String::from_utf16(units).map_err(|_| {
        "A lone surrogate (\\ud800 to \\udfff) can't be stored in a string".to_string()
    })
}

/// A quoted string literal (with its quotes) as its content.
pub(super) fn string_literal(s: &str) -> Result<String, String> {
    let inner = s
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .filter(|_| s.len() >= 2)
        .ok_or_else(|| format!("{} isn't a string literal", excerpt(s)))?;
    if inner.len() > MAX_STRING_LITERAL {
        return Err("This string literal is longer than 64 KiB".to_string());
    }
    let mut units = Vec::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => escape(&mut chars, &mut units)?,
            '"' => return Err("A \" inside a string must be written \\\"".to_string()),
            _ => {
                let mut buf = [0u16; 2];
                units.extend_from_slice(c.encode_utf16(&mut buf));
            }
        }
    }
    from_units(&units)
}

/// A quoted char literal (`'a'`, `'\n'`, `'\ud800'`) as its UTF-16 unit.
pub(super) fn char_literal(s: &str) -> Result<u16, String> {
    let bad = || format!("{} isn't a character", excerpt(s));
    let inner = s
        .strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .filter(|_| s.len() >= 2)
        .ok_or_else(bad)?;
    let mut units = Vec::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            escape(&mut chars, &mut units)?;
        } else {
            let mut buf = [0u16; 2];
            units.extend_from_slice(c.encode_utf16(&mut buf));
        }
        if units.len() > 1 {
            return Err(bad());
        }
    }
    match units.as_slice() {
        [u] => Ok(*u),
        _ => Err(bad()),
    }
}

// ---- Names and descriptors ----

/// A name as the printer writes it (`\\` and `\uXXXX` escapes, backticks
/// around a name with spaces) as raw text.
pub(super) fn name(s: &str) -> Result<String, String> {
    let mut units = Vec::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '`' => {}
            '\\' => {
                let mut tmp = Vec::new();
                escape(&mut chars, &mut tmp)?;
                units.extend(tmp);
            }
            _ => {
                let mut buf = [0u16; 2];
                units.extend_from_slice(c.encode_utf16(&mut buf));
            }
        }
    }
    if units.is_empty() {
        return Err("A name is empty".to_string());
    }
    from_units(&units)
}

/// The byte where the first `stop` character outside backticks is in `s`.
fn find_unticked(s: &str, stop: &[char]) -> Option<usize> {
    let mut tick = false;
    for (i, c) in s.char_indices() {
        if c == '`' {
            tick = !tick;
        } else if !tick && stop.contains(&c) {
            return Some(i);
        }
    }
    None
}

/// One type descriptor at the start of `s`: the raw descriptor and the
/// rest of `s`. `void` is allowed only where `allow_void` says.
pub(super) fn type_prefix(s: &str, allow_void: bool) -> Result<(String, &str), String> {
    let dims = s.bytes().take_while(|b| *b == b'[').count();
    if dims > MAX_DIMENSIONS {
        return Err("A type has more than 255 array dimensions".to_string());
    }
    let rest = s.get(dims..).unwrap_or_default();
    let mut out = "[".repeat(dims);
    let first = rest.chars().next().ok_or("A type is missing")?;
    match first {
        'Z' | 'B' | 'S' | 'C' | 'I' | 'J' | 'F' | 'D' => {
            out.push(first);
            Ok((out, rest.get(1..).unwrap_or_default()))
        }
        'V' => {
            if dims > 0 || !allow_void {
                return Err("void can only be a return type".to_string());
            }
            out.push('V');
            Ok((out, rest.get(1..).unwrap_or_default()))
        }
        'L' => {
            let body = rest.get(1..).unwrap_or_default();
            let end = find_unticked(body, &[';'])
                .ok_or_else(|| format!("{} isn't a type (a class type ends with ;)", excerpt(s)))?;
            let inner = body.get(..end).unwrap_or_default();
            out.push('L');
            for (k, segment) in inner.split('/').enumerate() {
                if k > 0 {
                    out.push('/');
                }
                if segment.is_empty() {
                    return Err(format!("{} has an empty name part", excerpt(s)));
                }
                out.push_str(&name(segment)?);
            }
            out.push(';');
            Ok((out, body.get(end + 1..).unwrap_or_default()))
        }
        _ => Err(format!("{} isn't a type", excerpt(s))),
    }
}

/// A whole type descriptor.
pub(super) fn type_desc(s: &str, allow_void: bool) -> Result<String, String> {
    let (t, rest) = type_prefix(s, allow_void)?;
    if !rest.is_empty() {
        return Err(format!("Unexpected text after a type: {}", excerpt(rest)));
    }
    Ok(t)
}

/// `(params)ret` at the start of `s`, and the rest.
pub(super) fn proto_prefix(s: &str) -> Result<(ProtoKey, &str), String> {
    let mut rest = s
        .strip_prefix('(')
        .ok_or_else(|| format!("{} isn't a prototype (it starts with ( )", excerpt(s)))?;
    let mut params = Vec::new();
    loop {
        if let Some(r) = rest.strip_prefix(')') {
            rest = r;
            break;
        }
        if rest.is_empty() {
            return Err("A prototype's ) is missing".to_string());
        }
        if params.len() >= 255 {
            return Err("A prototype has more than 255 parameters".to_string());
        }
        let (t, r) = type_prefix(rest, false)?;
        params.push(t);
        rest = r;
    }
    let (ret, rest) = type_prefix(rest, true)?;
    Ok((ProtoKey { params, ret }, rest))
}

/// A whole `(params)ret`.
pub(super) fn proto(s: &str) -> Result<ProtoKey, String> {
    let (p, rest) = proto_prefix(s)?;
    if !rest.is_empty() {
        return Err(format!(
            "Unexpected text after a prototype: {}",
            excerpt(rest)
        ));
    }
    Ok(p)
}

/// `Type->` at the start of `s`: the class and what follows the arrow.
fn member_class(s: &str) -> Result<(String, &str), String> {
    let (class, rest) = type_prefix(s, false)?;
    let rest = rest
        .strip_prefix("->")
        .ok_or_else(|| format!("{} isn't a member reference (no ->)", excerpt(s)))?;
    Ok((class, rest))
}

/// `Lcls;->name:Type`.
pub(super) fn field_ref(s: &str) -> Result<FieldKey, String> {
    let (class, rest) = member_class(s)?;
    let colon = find_unticked(rest, &[':'])
        .ok_or_else(|| format!("{} isn't a field reference (no :)", excerpt(s)))?;
    let name = name(rest.get(..colon).unwrap_or_default())?;
    let ty = type_desc(rest.get(colon + 1..).unwrap_or_default(), false)?;
    Ok(FieldKey { class, name, ty })
}

/// `Lcls;->name(params)ret`.
pub(super) fn method_ref(s: &str) -> Result<MethodKey, String> {
    let (class, rest) = member_class(s)?;
    let (name, proto) = method_sig(rest)?;
    Ok(MethodKey { class, name, proto })
}

/// `name(params)ret`.
pub(super) fn method_sig(s: &str) -> Result<(String, ProtoKey), String> {
    let open = find_unticked(s, &['('])
        .ok_or_else(|| format!("{} isn't a method (no prototype)", excerpt(s)))?;
    let name = name(s.get(..open).unwrap_or_default())?;
    let p = proto(s.get(open..).unwrap_or_default())?;
    Ok((name, p))
}

/// `name:Type`.
pub(super) fn field_sig(s: &str) -> Result<(String, String), String> {
    let colon = find_unticked(s, &[':'])
        .ok_or_else(|| format!("{} isn't a field (no :type)", excerpt(s)))?;
    let name = name(s.get(..colon).unwrap_or_default())?;
    let ty = type_desc(s.get(colon + 1..).unwrap_or_default(), false)?;
    Ok((name, ty))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn comments_strip_outside_quotes_only() {
        assert_eq!(
            strip_comment("const v0, 0x3fc00000    # 1.5f"),
            "const v0, 0x3fc00000"
        );
        assert_eq!(
            strip_comment("const-string v0, \"a # b\""),
            "const-string v0, \"a # b\""
        );
        assert_eq!(strip_comment("# whole"), "");
        assert_eq!(
            strip_comment("    .catch La#b; {:a .. :b} :c"),
            "    .catch La#b; {:a .. :b} :c"
        );
        assert_eq!(
            strip_comment("const-string v0, \"\\\"#\" # x"),
            "const-string v0, \"\\\"#\""
        );
    }

    #[test]
    fn operands_split_at_top_level_commas() {
        let parts = split_operands("{v0, v1}, Lx;->m(II)V", 10).unwrap();
        assert_eq!(parts, vec![(10, "{v0, v1}"), (20, "Lx;->m(II)V")]);
        let parts = split_operands("{v0}, call_site_0(\"a,b\", (I)V, 0x7)@Lx;->b()V", 0).unwrap();
        assert_eq!(parts.len(), 2);
        assert!(split_operands("v0, \"open", 0).is_err());
        assert!(split_operands("v0, {v1", 0).is_err());
        assert!(split_operands("v0,", 0).is_err());
    }

    #[test]
    fn numbers_read_as_the_printer_writes_them() {
        assert_eq!(number("0x7").unwrap(), Num::Int(7, None));
        assert_eq!(number("-0x2L").unwrap(), Num::Int(-2, Some('l')));
        assert_eq!(number("-0x1t").unwrap(), Num::Int(-1, Some('t')));
        assert_eq!(number("0x100s").unwrap(), Num::Int(256, Some('s')));
        assert_eq!(
            number("-0x8000000000000000L").unwrap(),
            Num::Int(i128::from(i64::MIN), Some('l'))
        );
        assert_eq!(number("1.5f").unwrap(), Num::Float(1.5));
        assert_eq!(number("2.5").unwrap(), Num::Double(2.5));
        assert_eq!(number("1.0E7").unwrap(), Num::Double(1.0e7));
        assert_eq!(number("-Infinity").unwrap(), Num::Double(f64::NEG_INFINITY));
        assert_eq!(number("Infinityf").unwrap(), Num::Float(f32::INFINITY));
        assert!(matches!(number("NaNf").unwrap(), Num::Float(f) if f.is_nan()));
        assert_eq!(number("12").unwrap(), Num::Int(12, None));
        assert!(number("012").is_err());
        assert!(number("inf").is_err());
        assert!(number("0x").is_err());
        assert!(number("0x11112222333344445").is_err());
    }

    #[test]
    fn strings_and_names_unescape() {
        assert_eq!(
            string_literal(r#""hi\n\"it\'s\"""#).unwrap(),
            "hi\n\"it's\""
        );
        assert_eq!(
            string_literal(r#""\u00e9\ud83d\ude00""#).unwrap(),
            "\u{e9}\u{1F600}"
        );
        assert!(string_literal(r#""\ud800""#).is_err());
        assert_eq!(char_literal(r"'\ud800'").unwrap(), 0xd800);
        assert_eq!(char_literal("'a'").unwrap(), u16::from(b'a'));
        assert_eq!(name(r"A\\u00e9").unwrap(), r"A\u00e9");
        assert_eq!(name(r"A\u00e9").unwrap(), "A\u{e9}");
        assert_eq!(name("`a b`").unwrap(), "a b");
        assert_eq!(type_desc("L`a b`/C;", false).unwrap(), "La b/C;");
        assert_eq!(type_desc("[[I", false).unwrap(), "[[I");
        assert!(type_desc("V", false).is_err());
        assert!(type_desc("[V", true).is_err());
        assert!(type_desc("La//b;", false).is_err());
    }

    #[test]
    fn references_read() {
        let m = method_ref("Lcom/a/B;->run(IJ[Ljava/lang/String;)V").unwrap();
        assert_eq!(m.key(), "Lcom/a/B;->run(IJ[Ljava/lang/String;)V");
        assert_eq!(m.proto.param_words(), 4);
        let f = field_ref("Lcom/a/B;->`we ird`:I").unwrap();
        assert_eq!(f.key(), "Lcom/a/B;->we ird:I");
        assert!(field_ref("Lcom/a/B;->x").is_err());
        assert!(method_ref("Lcom/a/B;->x(I").is_err());
        assert_eq!(proto("()V").unwrap().key(), "()V");
    }
}
