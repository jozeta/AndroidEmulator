//! INI and Java `.properties`, line by line: `[section]`, `key = value` and
//! `key: value`, quoted, number and literal values, and `#`, `;` and `!`
//! comments. Not a parser; it only picks colours.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, each_line, is_blank, is_space, scalar_role};

pub(super) fn scan(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    each_line(&mut c, line);
}

fn line(c: &mut Cur, le: usize) {
    let p = c.run_to(c.i, le, is_blank);
    c.put(p, Role::Plain);
    if c.i >= le {
        return;
    }
    match c.cur() {
        b';' | b'#' | b'!' => c.put(le, Role::Comment),
        b'[' => {
            let e = c.run_to(c.i, le, |x| x != b']');
            c.put((e + 1).min(le), Role::Tag);
        }
        _ => {
            let eq = c.run_to(c.i, le, |x| x != b'=' && x != b':');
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
            let v = c.run_to(c.i, le, is_blank);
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
}
