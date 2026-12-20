//! Shell: comments, quotes, `$` variables and keywords.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, in_list, is_space, is_word, quoted_end};

const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac",
    "in", "function", "select", "return", "exit", "export", "local", "readonly", "set", "unset",
    "break", "continue", "source", "alias", "declare", "shift", "trap", "eval", "exec",
];

/// A byte that ends a word.
fn ends_word(c: u8) -> bool {
    is_space(c)
        || matches!(
            c,
            b'"' | b'\''
                | b'`'
                | b'$'
                | b'|'
                | b'&'
                | b';'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'{'
                | b'}'
                | b'='
                | b'['
                | b']'
        )
}

pub(super) fn scan(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    let n = c.len();
    while !c.done() {
        let ch = c.cur();
        if is_space(ch) {
            let e = c.run(c.i, is_space);
            c.emit(e, Role::Plain);
        } else if ch == b'#'
            && (c.i == 0 || is_space(c.prev()) || matches!(c.prev(), b';' | b'|' | b'&' | b'('))
        {
            let e = c.line_end(c.i);
            c.emit(e, Role::Comment);
        } else if ch == b'\'' {
            // No escapes inside single quotes.
            let e = c.find(c.i + 1, "'").map_or(n, |p| p + 1);
            c.emit(e, Role::Str);
        } else if ch == b'"' {
            let e = quoted_end(&c, c.i, c.len(), true, true, false);
            c.emit(e, Role::Str);
        } else if ch == b'$' {
            let next = c.at(c.i + 1);
            if next == b'{' {
                let le = c.line_end(c.i);
                let e = c.find_to(c.i + 2, le, "}").map_or(le, |p| p + 1);
                c.emit(e, Role::Type);
            } else if is_word(next) && next < 0x80 {
                let e = c.run(c.i + 1, is_word);
                c.emit(e, Role::Type);
            } else if matches!(next, b'?' | b'#' | b'@' | b'*' | b'!' | b'$' | b'-') {
                c.emit(c.i + 2, Role::Type);
            } else {
                c.emit(c.i + 1, Role::Punct);
            }
        } else if matches!(
            ch,
            b'|' | b'&'
                | b';'
                | b'('
                | b')'
                | b'<'
                | b'>'
                | b'{'
                | b'}'
                | b'='
                | b'['
                | b']'
                | b'`'
        ) {
            c.emit(c.i + 1, Role::Punct);
        } else {
            let e = c.run(c.i, |x| !ends_word(x));
            let role = if in_list(KEYWORDS, c.slice(c.i, e)) {
                Role::Keyword
            } else {
                Role::Plain
            };
            c.emit(e, role);
        }
    }
}
