//! YAML, line by line: comments, `key:`, list dashes, quoted and bare
//! scalars, anchors (`&a`), aliases (`*a`), tags (`!!str`) and the document
//! markers `---` and `...`. Not a parser; it only picks colours.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, each_line, gap, is_blank, quoted_end, scalar_role};

pub(super) fn scan(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    each_line(&mut c, line);
}

fn line(c: &mut Cur, le: usize) {
    let p = c.run_to(c.i, le, is_blank);
    let at_start = p == c.i;
    c.put(p, Role::Plain);
    if c.i >= le {
        return;
    }
    if c.cur() == b'#' {
        c.put(le, Role::Comment);
        return;
    }
    if at_start && (c.starts("---") || c.starts("...")) && gap(c, c.i + 3, le) {
        c.put(c.i + 3, Role::Special);
    }
    // List markers: `- `, also nested (`- - a`).
    while c.i < le && c.cur() == b'-' && gap(c, c.i + 1, le) {
        c.put(c.i + 1, Role::Punct);
        let b = c.run_to(c.i, le, is_blank);
        c.put(b, Role::Plain);
    }
    // `key:` when a colon followed by a blank (or the line's end) comes
    // before any comment.
    if c.i < le
        && !matches!(c.cur(), b'{' | b'[' | b'#')
        && let Some(colon) = key_colon(c, le)
    {
        c.put(colon, Role::Key);
        c.put(colon + 1, Role::Punct);
    }
    // The value.
    let start = c.i;
    while c.i < le {
        let ch = c.cur();
        if is_blank(ch) {
            let b = c.run_to(c.i, le, is_blank);
            c.put(b, Role::Plain);
        } else if ch == b'#' && (c.i == start || is_blank(c.prev())) {
            c.put(le, Role::Comment);
        } else if ch == b'"' || ch == b'\'' {
            let e = quoted_end(c, c.i, le, false, ch == b'"', ch == b'\'');
            c.put(e, Role::Str);
        } else if matches!(ch, b'&' | b'*' | b'!') && !gap(c, c.i + 1, le) {
            let e = c.run_to(c.i, le, |x| !is_blank(x));
            c.put(e, Role::Special);
        } else if matches!(ch, b'[' | b']' | b'{' | b'}' | b',' | b'|' | b'>') {
            c.put(c.i + 1, Role::Punct);
        } else {
            let e = c.run_to(c.i, le, |x| {
                !is_blank(x) && !matches!(x, b',' | b']' | b'}')
            });
            let e = e.max(c.i + 1);
            let role = scalar_role(c.slice(c.i, e));
            c.put(e, role);
        }
    }
}

/// The colon that ends the key at the cursor, if the line has one. The
/// bytes looked at are paid for.
fn key_colon(c: &Cur, le: usize) -> Option<usize> {
    let q = c.cur();
    let mut k = c.i;
    if q == b'"' || q == b'\'' {
        k = quoted_end(c, c.i, le, false, q == b'"', q == b'\'');
        if c.at(k.checked_sub(1)?) != q || k <= c.i + 1 {
            return None;
        }
    } else {
        while k < le {
            let x = c.at(k);
            if x == b':' && gap(c, k + 1, le) {
                break;
            }
            if x == b'#' && k > c.i && is_blank(c.at(k - 1)) {
                let _ = c.pay(k - c.i);
                return None;
            }
            k += 1;
        }
        if !c.pay(k - c.i) {
            return None;
        }
    }
    (k < le && k > c.i && c.at(k) == b':' && gap(c, k + 1, le)).then_some(k)
}
