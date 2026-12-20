//! CSS: selectors, properties, values, comments and at-rules.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, is_space, quoted_end};

/// Where a piece of text sits in a rule.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Selector,
    Property,
    Value,
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-') || c >= 0x80
}

/// A byte that ends a run of selector text.
fn ends_selector(c: u8) -> bool {
    is_space(c) || matches!(c, b'{' | b'}' | b';' | b',' | b'"' | b'\'')
}

pub(super) fn scan(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    let mut depth = 0usize;
    // At the start of a declaration or rule inside braces, the first
    // token decides what it is.
    let mut decl_start = true;
    let mut mode = Mode::Selector;
    while !c.done() {
        let ch = c.cur();
        if is_space(ch) {
            let e = c.run(c.i, is_space);
            c.emit(e, Role::Plain);
            continue;
        }
        if c.starts("/*") {
            let e = c.find(c.i + 2, "*/").map_or(c.len(), |p| p + 2);
            c.emit(e, Role::Comment);
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            let e = quoted_end(&c, c.i, c.len(), false, true, false);
            c.emit(e, Role::Str);
            continue;
        }
        match ch {
            b'{' => {
                depth += 1;
                decl_start = true;
                mode = Mode::Selector;
                c.emit(c.i + 1, Role::Punct);
                continue;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                decl_start = true;
                mode = Mode::Selector;
                c.emit(c.i + 1, Role::Punct);
                continue;
            }
            b';' => {
                decl_start = true;
                mode = Mode::Selector;
                c.emit(c.i + 1, Role::Punct);
                continue;
            }
            b'@' => {
                let e = c.run(c.i + 1, is_ident);
                c.emit(e, Role::Keyword);
                decl_start = false;
                mode = Mode::Selector;
                continue;
            }
            _ => {}
        }
        if decl_start && depth > 0 {
            // A rule with a block is a nested selector; a declaration
            // ends at `;` or `}` first.
            let next = c.run(c.i, |x| !matches!(x, b';' | b'{' | b'}'));
            mode = if c.at(next) == b'{' {
                Mode::Selector
            } else {
                Mode::Property
            };
        }
        decl_start = false;
        match mode {
            Mode::Selector => {
                if ch == b',' {
                    c.emit(c.i + 1, Role::Punct);
                } else {
                    let e = c.run(c.i, |x| !ends_selector(x) && !(x == b'/'));
                    // A lone `/` that is no comment start stays in the run.
                    let e = if e == c.i { c.i + 1 } else { e };
                    c.emit(e, Role::Tag);
                }
            }
            Mode::Property => {
                if ch == b':' {
                    mode = Mode::Value;
                    c.emit(c.i + 1, Role::Punct);
                } else if is_ident(ch) {
                    let e = c.run(c.i, is_ident);
                    c.emit(e, Role::AttrName);
                } else {
                    c.emit(c.i + 1, Role::Plain);
                }
            }
            Mode::Value => value(&mut c, ch),
        }
    }
}

/// One piece of a declaration's value.
fn value(c: &mut Cur, ch: u8) {
    let next = c.at(c.i + 1);
    if ch == b'!' {
        let e = c.run(c.i + 1, is_ident);
        c.emit(e, Role::Keyword);
    } else if ch == b'#' {
        let e = c.run(c.i + 1, is_ident);
        c.emit(e, Role::Number);
    } else if ch.is_ascii_digit()
        || (matches!(ch, b'.' | b'-' | b'+') && (next.is_ascii_digit() || next == b'.'))
    {
        let e = c.run(c.i + 1, |x| is_ident(x) || x == b'.' || x == b'%');
        c.emit(e, Role::Number);
    } else if is_ident(ch) {
        let e = c.run(c.i, is_ident);
        c.emit(e, Role::Plain);
    } else if matches!(ch, b'(' | b')' | b',' | b'/' | b':' | b'+' | b'*') {
        c.emit(c.i + 1, Role::Punct);
    } else {
        c.emit(c.i + 1, Role::Plain);
    }
}
