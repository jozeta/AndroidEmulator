//! Simple line-based colours for YAML, INI and Markdown: comments, keys,
//! strings and a few markers. Not parsers; they only pick colours.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, in_list, is_number, is_space, quoted_end};

const LITERALS: &[&str] = &[
    "true", "false", "null", "yes", "no", "on", "off", "True", "False", "Null", "Yes", "No", "On",
    "Off", "TRUE", "FALSE", "NULL", "~",
];

fn is_blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t')
}

/// Runs `line` for each line of the text with the cursor at its start;
/// `line` gets the line's end and leaves the cursor anywhere up to it. The
/// newline is then taken as plain text.
fn each_line(c: &mut Cur, mut line: impl FnMut(&mut Cur, usize)) {
    while !c.done() {
        let le = c.line_end(c.i);
        line(c, le);
        c.put(le, Role::Plain);
        c.put(le + 1, Role::Plain);
    }
}

/// A colour for a bare value: number, literal or nothing.
fn scalar_role(w: &[u8]) -> Role {
    if is_number(w) {
        Role::Number
    } else if in_list(LITERALS, w) {
        Role::Literal
    } else {
        Role::Plain
    }
}

pub(super) fn yaml(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    each_line(&mut c, yaml_line);
}

/// Whether the byte at `k` ends a token: a blank, or the line's end.
fn yaml_gap(c: &Cur, k: usize, le: usize) -> bool {
    k >= le || is_blank(c.at(k))
}

fn yaml_line(c: &mut Cur, le: usize) {
    let p = c.run(c.i, is_blank).min(le);
    let at_start = p == c.i;
    c.put(p, Role::Plain);
    if c.i >= le {
        return;
    }
    if c.cur() == b'#' {
        c.put(le, Role::Comment);
        return;
    }
    if at_start && (c.starts("---") || c.starts("...")) && yaml_gap(c, c.i + 3, le) {
        c.put(c.i + 3, Role::Special);
    }
    // List markers: `- `, also nested (`- - a`).
    while c.i < le && c.cur() == b'-' && yaml_gap(c, c.i + 1, le) {
        c.put(c.i + 1, Role::Punct);
        let b = c.run(c.i, is_blank).min(le);
        c.put(b, Role::Plain);
    }
    // `key:` when a colon followed by a blank (or the line's end) comes
    // before any comment.
    if c.i < le
        && !matches!(c.cur(), b'{' | b'[' | b'#')
        && let Some(colon) = yaml_key_colon(c, le)
    {
        c.put(colon, Role::Key);
        c.put(colon + 1, Role::Punct);
    }
    // The value.
    let start = c.i;
    while c.i < le {
        let ch = c.cur();
        if is_blank(ch) {
            let b = c.run(c.i, is_blank).min(le);
            c.put(b, Role::Plain);
        } else if ch == b'#' && (c.i == start || is_blank(c.prev())) {
            c.put(le, Role::Comment);
        } else if ch == b'"' || ch == b'\'' {
            let e = quoted_end(c, c.i, false, ch == b'"', ch == b'\'').min(le);
            c.put(e, Role::Str);
        } else if matches!(ch, b'&' | b'*' | b'!') && !yaml_gap(c, c.i + 1, le) {
            let e = c.run(c.i, |x| !is_blank(x)).min(le);
            c.put(e, Role::Special);
        } else if matches!(ch, b'[' | b']' | b'{' | b'}' | b',' | b'|' | b'>') {
            c.put(c.i + 1, Role::Punct);
        } else {
            let e = c
                .run(c.i, |x| !is_blank(x) && !matches!(x, b',' | b']' | b'}'))
                .min(le);
            let e = e.max(c.i + 1);
            let role = scalar_role(c.slice(c.i, e));
            c.put(e, role);
        }
    }
}

/// The colon that ends the key at the cursor, if the line has one.
fn yaml_key_colon(c: &Cur, le: usize) -> Option<usize> {
    let q = c.cur();
    let mut k = c.i;
    if q == b'"' || q == b'\'' {
        k = quoted_end(c, c.i, false, q == b'"', q == b'\'');
        if c.at(k.checked_sub(1)?) != q || k <= c.i + 1 {
            return None;
        }
    } else {
        while k < le {
            let x = c.at(k);
            if x == b':' && yaml_gap(c, k + 1, le) {
                break;
            }
            if x == b'#' && k > c.i && is_blank(c.at(k - 1)) {
                return None;
            }
            k += 1;
        }
    }
    (k < le && k > c.i && c.at(k) == b':' && yaml_gap(c, k + 1, le)).then_some(k)
}

pub(super) fn ini(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    each_line(&mut c, |c, le| {
        let p = c.run(c.i, is_blank).min(le);
        c.put(p, Role::Plain);
        if c.i >= le {
            return;
        }
        match c.cur() {
            b';' | b'#' => c.put(le, Role::Comment),
            b'[' => {
                let e = c.run(c.i, |x| x != b']').min(le);
                c.put((e + 1).min(le), Role::Tag);
            }
            _ => {
                let eq = c.run(c.i, |x| x != b'=' && x != b':').min(le);
                if eq >= le || eq == c.i {
                    return;
                }
                let mut key_end = eq;
                while key_end > c.i && is_blank(c.at(key_end - 1)) {
                    key_end -= 1;
                }
                c.put(key_end, Role::Key);
                c.put(eq, Role::Plain);
                c.put(eq + 1, Role::Punct);
                let v = c.run(c.i, is_blank).min(le);
                c.put(v, Role::Plain);
                let mut end = le;
                while end > c.i && is_space(c.at(end - 1)) {
                    end -= 1;
                }
                let role = if matches!(c.cur(), b'"' | b'\'') {
                    Role::Str
                } else {
                    scalar_role(c.slice(c.i, end))
                };
                c.put(end, role);
            }
        }
    });
}

pub(super) fn markdown(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    let mut fence: Option<u8> = None;
    each_line(&mut c, |c, le| {
        let p = c.run(c.i, is_blank).min(le);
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
            let hashes = c.run(c.i, |x| x == b'#');
            if hashes - c.i <= 6 && (hashes >= le || is_blank(c.at(hashes))) {
                c.put(le, Role::Keyword);
                return;
            }
        }
        let marker = match ch {
            b'>' => Some(c.i + 1),
            b'-' | b'*' | b'+' if yaml_gap(c, c.i + 1, le) => Some(c.i + 1),
            b'0'..=b'9' => {
                let d = c.run(c.i, |x| x.is_ascii_digit());
                (c.at(d) == b'.' && yaml_gap(c, d + 1, le)).then_some(d + 1)
            }
            _ => None,
        };
        if let Some(m) = marker {
            c.put(m, Role::Punct);
        }
        // Inline code: from a backtick to the next one on the line.
        while c.i < le {
            let tick = c.run(c.i, |x| x != b'`').min(le);
            c.put(tick, Role::Plain);
            if c.i >= le {
                break;
            }
            let close = c.run(c.i + 1, |x| x != b'`').min(le);
            if close >= le {
                c.put(le, Role::Plain);
            } else {
                c.put(close + 1, Role::Str);
            }
        }
    });
}
