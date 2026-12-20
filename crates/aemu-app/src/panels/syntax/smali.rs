//! Smali: comments, directives (`.method`), instructions, registers (`v0`,
//! `p1`), labels (`:cond_0`), type descriptors, strings and numbers.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, is_number, is_space, quoted_end};

/// A byte inside a smali word (names, registers, numbers, descriptors).
fn is_part(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'_' | b'$' | b'/' | b'<' | b'>' | b'-' | b'.' | b';' | b'['
        )
        || c >= 0x80
}

pub(super) fn scan(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    // Whether only blanks came before on this line.
    let mut first = true;
    while !c.done() {
        let ch = c.cur();
        if ch == b'\n' {
            first = true;
            c.emit(c.i + 1, Role::Plain);
        } else if is_space(ch) {
            let e = c.run(c.i, |x| is_space(x) && x != b'\n');
            c.emit(e, Role::Plain);
        } else if ch == b'#' {
            let e = c.line_end(c.i);
            c.emit(e, Role::Comment);
        } else if ch == b'"' {
            let e = quoted_end(&c, c.i, c.len(), false, true, false);
            c.emit(e, Role::Str);
            first = false;
        } else if c.starts("->") {
            c.emit(c.i + 2, Role::Punct);
            first = false;
        } else if matches!(ch, b'{' | b'}' | b'(' | b')' | b',' | b'=') {
            c.emit(c.i + 1, Role::Punct);
            first = false;
        } else if ch == b':' {
            let e = c.run(c.i + 1, is_part);
            c.emit(e, Role::Special);
            first = false;
        } else if ch == b'.' && first && c.at(c.i + 1).is_ascii_alphabetic() {
            let e = c.run(c.i + 1, is_part);
            c.emit(e, Role::Keyword);
            first = false;
        } else if is_part(ch) {
            let e = word_end(&c, c.i).max(c.i + 1);
            let w = c.slice(c.i, e);
            let role = if first {
                Role::Keyword
            } else if is_register(w) {
                Role::AttrName
            } else if is_number(w) || is_literal_number(w) {
                Role::Number
            } else if is_descriptor(w) {
                Role::Type
            } else {
                Role::Plain
            };
            first = false;
            c.emit(e, role);
        } else {
            c.emit(c.i + 1, Role::Plain);
            first = false;
        }
    }
}

/// The end of the word at `from`: a run of word bytes that a `->` ends.
/// Every byte looked at is paid for (through [`Cur::run`]).
fn word_end(c: &Cur, from: usize) -> usize {
    let mut e = from;
    loop {
        e = c.run(e, |x| is_part(x) && x != b'-');
        if c.at(e) == b'-' && c.at(e + 1) != b'>' {
            e += 1;
        } else {
            return e;
        }
    }
}

/// A register: `v` (local) or `p` (parameter) and a number (`v0`, `p12`).
fn is_register(w: &[u8]) -> bool {
    matches!(w, [b'v' | b'p', rest @ ..] if !rest.is_empty() && rest.iter().all(u8::is_ascii_digit))
}

/// `0x1F`, `-0x1L`, `5s` and the like: a number with a type suffix.
fn is_literal_number(w: &[u8]) -> bool {
    let w = w.strip_prefix(b"-").unwrap_or(w);
    let body = match w.split_last() {
        Some((b'L' | b'l' | b'S' | b's' | b't' | b'T' | b'f' | b'F' | b'd' | b'D', rest))
            if !rest.is_empty() =>
        {
            rest
        }
        _ => w,
    };
    is_number(body)
}

/// A class descriptor (`Lfoo/Bar;`, `[Lfoo;`) or an array of primitives.
fn is_descriptor(w: &[u8]) -> bool {
    let w = w.iter().position(|&x| x != b'[').and_then(|k| w.get(k..));
    matches!(w, Some([b'L', .., b';']))
}
