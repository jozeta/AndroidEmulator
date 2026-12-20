//! Markdown, line by line: headings, code fences (their lines as code),
//! quote and list markers, inline code, emphasis markers (`*`, `_`, `~~`)
//! and links. A link is coloured as text (`[label]` and `(target)`); nothing
//! is followed, fetched or rendered.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, each_line, gap, is_blank, is_space};

pub(super) fn scan(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    let mut fence: Option<u8> = None;
    each_line(&mut c, |c, le| {
        let p = c.run_to(c.i, le, is_blank);
        let ch = c.at(p);
        let is_fence =
            (ch == b'`' || ch == b'~') && c.at(p + 1) == ch && c.at(p + 2) == ch && p + 2 < le;
        if let Some(open) = fence {
            if is_fence && ch == open {
                fence = None;
                c.put(le, Role::Special);
            } else {
                c.put(le, Role::Str);
            }
            return;
        }
        if is_fence {
            fence = Some(ch);
            c.put(le, Role::Special);
            return;
        }
        c.put(p, Role::Plain);
        if ch == b'#' {
            let hashes = c.run_to(c.i, le, |x| x == b'#');
            if hashes - c.i <= 6 && (hashes >= le || is_blank(c.at(hashes))) {
                c.put(le, Role::Keyword);
                return;
            }
        }
        let marker = match ch {
            b'>' => Some(c.i + 1),
            b'-' | b'*' | b'+' if gap(c, c.i + 1, le) => Some(c.i + 1),
            b'0'..=b'9' => {
                let d = c.run_to(c.i, le, |x| x.is_ascii_digit());
                (c.at(d) == b'.' && gap(c, d + 1, le)).then_some(d + 1)
            }
            _ => None,
        };
        if let Some(m) = marker {
            c.put(m, Role::Punct);
        }
        inline(c, le);
    });
}

/// A byte that may start something inline.
fn special(x: u8) -> bool {
    matches!(x, b'`' | b'*' | b'_' | b'~' | b'[' | b'!')
}

/// A letter or digit (for `_` inside a word, which is not emphasis).
fn wordy(x: u8) -> bool {
    x.is_ascii_alphanumeric() || x >= 0x80
}

/// The first `pat` at or after `from` on the line, remembered: a later
/// start before the remembered place finds the same one, and once none is
/// left none is looked for again. Keeps the link look-aheads linear.
struct Next {
    pat: &'static str,
    /// `(searched from, found)`.
    known: Option<(usize, Option<usize>)>,
}

impl Next {
    fn new(pat: &'static str) -> Self {
        Next { pat, known: None }
    }

    fn at_or_after(&mut self, c: &Cur, from: usize, le: usize) -> Option<usize> {
        if let Some((start, found)) = self.known
            && start <= from
        {
            match found {
                None => return None,
                Some(k) if k >= from => return Some(k),
                Some(_) => {}
            }
        }
        let found = c.find_to(from, le, self.pat);
        self.known = Some((from, found));
        found
    }
}

/// Inline code, emphasis markers and links, up to the line's end `le`.
fn inline(c: &mut Cur, le: usize) {
    let mut close_bracket = Next::new("]");
    let mut close_paren = Next::new(")");
    while c.i < le {
        let plain = c.run_to(c.i, le, |x| !special(x));
        c.put(plain, Role::Plain);
        if c.i >= le {
            break;
        }
        match c.cur() {
            b'`' => {
                // From a backtick to the next one; without one the rest of
                // the line is text.
                let close = c.run_to(c.i + 1, le, |x| x != b'`');
                if close >= le {
                    c.put(le, Role::Plain);
                } else {
                    c.put(close + 1, Role::Str);
                }
            }
            ch @ (b'*' | b'_' | b'~') => {
                let end = c.run_to(c.i, le, |x| x == ch);
                let n = end - c.i;
                let before = c.prev();
                let after = c.at(end);
                // The line's ends and blanks are edges; a marker touches text.
                let edge = |x: u8| x == 0 || is_space(x);
                let touches = !edge(after) || !edge(before);
                let inside_word = ch == b'_' && wordy(before) && wordy(after);
                let fits = if ch == b'~' { n == 2 } else { n <= 3 };
                let role = if fits && touches && !inside_word {
                    Role::Type
                } else {
                    Role::Plain
                };
                c.put(end, role);
            }
            b'!' if c.at(c.i + 1) != b'[' => c.put(c.i + 1, Role::Plain),
            _ => link(c, le, &mut close_bracket, &mut close_paren),
        }
    }
}

/// `[label](target)` or `![label](target)` at the cursor, coloured as
/// text; anything else is a plain `[` (or `![`).
fn link(c: &mut Cur, le: usize, close_bracket: &mut Next, close_paren: &mut Next) {
    let open = if c.cur() == b'!' { c.i + 1 } else { c.i };
    let target = close_bracket
        .at_or_after(c, open + 1, le)
        .filter(|&rb| c.at(rb + 1) == b'(')
        .and_then(|rb| Some((rb, close_paren.at_or_after(c, rb + 2, le)?)));
    match target {
        Some((rb, rp)) => {
            c.put(rb + 1, Role::Key);
            c.put(rp + 1, Role::Str);
        }
        None => c.put(open + 1, Role::Plain),
    }
}
