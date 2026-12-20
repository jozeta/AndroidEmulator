//! Tokenizers for code and data formats, for the file viewer's colours.
//!
//! The text is untrusted file content: every scanner moves forward only,
//! never indexes (`get` and the [`Cur`] helpers), pays for every byte it
//! consumes from a [`Steps`] budget (past it the rest is plain), and
//! pushes spans that touch and cover the text in order on char
//! boundaries. Nothing here logs or interprets the text.
#![deny(clippy::indexing_slicing)]

mod clike;
mod css;
mod data;
mod shell;
mod smali;
mod sql;

use super::highlight::{Lang, Out, Role};

/// The step budget of one tokenizer run. A run costs one step per byte
/// consumed; the budget is [`STEPS_PER_BYTE`] per byte of text.
pub(super) struct Steps {
    left: usize,
    exhausted: bool,
}

/// Steps allowed per byte of text (plan decision 3).
pub(super) const STEPS_PER_BYTE: usize = 4;

impl Steps {
    pub(super) fn per_byte(len: usize) -> Self {
        Self::with_limit(len.saturating_mul(STEPS_PER_BYTE))
    }

    pub(super) fn with_limit(left: usize) -> Self {
        Steps {
            left,
            exhausted: false,
        }
    }

    /// Pays `n` steps; false (and spent) when the budget is short.
    fn spend(&mut self, n: usize) -> bool {
        if n > self.left {
            self.left = 0;
            self.exhausted = true;
            false
        } else {
            self.left -= n;
            true
        }
    }

    /// Whether a tokenizer ran out and left the rest plain.
    pub(super) fn exhausted(&self) -> bool {
        self.exhausted
    }
}

/// Colours `text` as one of the formats of this module into `out`.
/// Formats it does not know (the Traffic ones) stay plain.
pub(super) fn tokenize(text: &str, lang: Lang, out: &mut Out, steps: &mut Steps) {
    match lang {
        Lang::JavaScript => clike::scan(text, &clike::JAVASCRIPT, out, steps),
        Lang::TypeScript => clike::scan(text, &clike::TYPESCRIPT, out, steps),
        Lang::Kotlin => clike::scan(text, &clike::KOTLIN, out, steps),
        Lang::Java => clike::scan(text, &clike::JAVA, out, steps),
        Lang::Css => css::scan(text, out, steps),
        Lang::Sql => sql::scan(text, out, steps),
        Lang::Shell => shell::scan(text, out, steps),
        Lang::Yaml => data::yaml(text, out, steps),
        Lang::Ini => data::ini(text, out, steps),
        Lang::Markdown => data::markdown(text, out, steps),
        Lang::Smali => smali::scan(text, out, steps),
        Lang::Plain | Lang::Html | Lang::Xml | Lang::Json | Lang::HttpHead => {
            out.push(0, text.len(), Role::Plain);
        }
    }
}

/// A forward-only cursor over the text. Every colour goes through
/// [`Cur::emit`], which pays the steps and keeps ends on char boundaries.
pub(super) struct Cur<'a> {
    t: &'a str,
    pub b: &'a [u8],
    pub i: usize,
    out: &'a mut Out,
    steps: &'a mut Steps,
}

impl<'a> Cur<'a> {
    pub fn new(t: &'a str, out: &'a mut Out, steps: &'a mut Steps) -> Self {
        Cur {
            t,
            b: t.as_bytes(),
            i: 0,
            out,
            steps,
        }
    }

    pub fn len(&self) -> usize {
        self.b.len()
    }

    pub fn done(&self) -> bool {
        self.i >= self.b.len()
    }

    /// The byte at `k`, or 0 past the end.
    pub fn at(&self, k: usize) -> u8 {
        self.b.get(k).copied().unwrap_or(0)
    }

    /// The byte at the cursor.
    pub fn cur(&self) -> u8 {
        self.at(self.i)
    }

    /// The byte before the cursor (0 at the start).
    pub fn prev(&self) -> u8 {
        self.i.checked_sub(1).map_or(0, |k| self.at(k))
    }

    pub fn starts(&self, pat: &str) -> bool {
        self.b
            .get(self.i..)
            .is_some_and(|r| r.starts_with(pat.as_bytes()))
    }

    /// Where `pat` next starts at or after `from`.
    pub fn find(&self, from: usize, pat: &str) -> Option<usize> {
        let p = pat.as_bytes();
        if p.is_empty() {
            return None;
        }
        let rest = self.b.get(from..)?;
        rest.windows(p.len()).position(|w| w == p).map(|k| k + from)
    }

    /// The end of the line holding `from` (its `\n`, or the text end).
    pub fn line_end(&self, from: usize) -> usize {
        self.b
            .get(from..)
            .and_then(|r| r.iter().position(|&x| x == b'\n'))
            .map_or(self.len(), |k| k + from)
    }

    /// The end of the run of bytes from `from` that satisfy `f`. `f` must
    /// hold for every byte of 0x80 and up, so a run never ends inside a
    /// character.
    pub fn run(&self, from: usize, f: impl Fn(u8) -> bool) -> usize {
        self.b
            .get(from..)
            .and_then(|r| r.iter().position(|&x| !f(x)))
            .map_or(self.len(), |k| k + from)
    }

    /// The bytes `a..b` (empty when out of range).
    pub fn slice(&self, a: usize, b: usize) -> &'a [u8] {
        self.b.get(a..b).unwrap_or(&[])
    }

    /// Colours the text from the cursor to `end` (at least one byte) and
    /// moves on. When the budget is short, the rest becomes plain.
    pub fn emit(&mut self, end: usize, role: Role) {
        let n = self.len();
        let mut end = end.max(self.i + 1).min(n);
        while end < n && !self.t.is_char_boundary(end) {
            end += 1;
        }
        if !self.steps.spend(end - self.i) {
            self.out.push(self.i, n, Role::Plain);
            self.i = n;
            return;
        }
        self.out.push(self.i, end, role);
        self.i = end;
    }

    /// Like [`Cur::emit`], but nothing when `end` is not ahead.
    pub fn put(&mut self, end: usize, role: Role) {
        if end > self.i {
            self.emit(end, role);
        }
    }
}

pub(super) fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// An identifier byte (non-ASCII bytes belong to words).
pub(super) fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || c >= 0x80
}

pub(super) fn is_word_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || matches!(c, b'_' | b'$') || c >= 0x80
}

pub(super) fn in_list(list: &[&str], w: &[u8]) -> bool {
    list.iter().any(|k| k.as_bytes() == w)
}

/// Whether `w` is an optional sign, then digits with an optional point,
/// or `0x` and hex digits.
pub(super) fn is_number(w: &[u8]) -> bool {
    let w = match w.split_first() {
        Some((b'-' | b'+', rest)) => rest,
        _ => w,
    };
    if let Some(hex) = w.strip_prefix(b"0x").or_else(|| w.strip_prefix(b"0X")) {
        return !hex.is_empty() && hex.iter().all(u8::is_ascii_hexdigit);
    }
    let digits = w.iter().filter(|c| c.is_ascii_digit()).count();
    digits > 0
        && w.iter().filter(|&&c| c == b'.').count() <= 1
        && w.iter().all(|&c| c.is_ascii_digit() || c == b'.')
}

/// The end of a quoted piece that starts with the quote at `from`: after
/// the closing quote, at the line's end when the quote is missing and the
/// piece is not `multiline`, or at the text end. With `backslash`, a
/// backslash skips the next byte; with `doubled`, two quotes in a row are
/// one inside the piece.
pub(super) fn quoted_end(
    c: &Cur,
    from: usize,
    multiline: bool,
    backslash: bool,
    doubled: bool,
) -> usize {
    let q = c.at(from);
    let n = c.len();
    let mut j = from + 1;
    while j < n {
        let x = c.at(j);
        if backslash && x == b'\\' {
            j += 2;
        } else if x == q {
            if doubled && c.at(j + 1) == q {
                j += 2;
            } else {
                return j + 1;
            }
        } else if x == b'\n' && !multiline {
            return j;
        } else {
            j += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests;
