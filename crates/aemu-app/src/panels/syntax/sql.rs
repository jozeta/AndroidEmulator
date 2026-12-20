//! SQL: keywords (case-insensitive), types, strings, quoted names,
//! comments and numbers.

use super::super::highlight::{Out, Role};
use super::{Cur, Steps, in_list, is_space, is_word, is_word_start, quoted_end};

const KEYWORDS: &[&str] = &[
    "add",
    "all",
    "alter",
    "and",
    "as",
    "asc",
    "between",
    "by",
    "case",
    "check",
    "column",
    "commit",
    "constraint",
    "create",
    "cross",
    "database",
    "default",
    "delete",
    "desc",
    "distinct",
    "drop",
    "else",
    "end",
    "exists",
    "foreign",
    "from",
    "full",
    "group",
    "having",
    "if",
    "in",
    "index",
    "inner",
    "insert",
    "into",
    "is",
    "join",
    "key",
    "left",
    "like",
    "limit",
    "not",
    "null",
    "offset",
    "on",
    "or",
    "order",
    "outer",
    "pragma",
    "primary",
    "references",
    "replace",
    "right",
    "rollback",
    "select",
    "set",
    "table",
    "then",
    "transaction",
    "union",
    "unique",
    "update",
    "values",
    "view",
    "when",
    "where",
    "with",
    "begin",
    "explain",
    "vacuum",
    "true",
    "false",
];

const TYPES: &[&str] = &[
    "bigint",
    "blob",
    "boolean",
    "char",
    "date",
    "datetime",
    "decimal",
    "double",
    "float",
    "int",
    "integer",
    "numeric",
    "real",
    "smallint",
    "text",
    "time",
    "timestamp",
    "varchar",
];

/// `w` in lower case in `buf`, when it is short enough to be a keyword.
fn lower<'b>(w: &[u8], buf: &'b mut [u8; 16]) -> Option<&'b [u8]> {
    let dst = buf.get_mut(..w.len())?;
    for (d, s) in dst.iter_mut().zip(w) {
        *d = s.to_ascii_lowercase();
    }
    buf.get(..w.len())
}

pub(super) fn scan(text: &str, out: &mut Out, steps: &mut Steps) {
    let mut c = Cur::new(text, out, steps);
    let n = c.len();
    while !c.done() {
        let ch = c.cur();
        if is_space(ch) {
            let e = c.run(c.i, is_space);
            c.emit(e, Role::Plain);
        } else if c.starts("--") {
            let e = c.line_end(c.i);
            c.emit(e, Role::Comment);
        } else if c.starts("/*") {
            let e = c.find(c.i + 2, "*/").map_or(n, |p| p + 2);
            c.emit(e, Role::Comment);
        } else if matches!(ch, b'\'' | b'"' | b'`') {
            let e = quoted_end(&c, c.i, c.len(), true, false, true);
            c.emit(e, Role::Str);
        } else if ch.is_ascii_digit() {
            let e = c.run(c.i, |x| is_word(x) || x == b'.');
            c.emit(e, Role::Number);
        } else if is_word_start(ch) {
            let e = c.run(c.i, is_word);
            let mut buf = [0u8; 16];
            let role = match lower(c.slice(c.i, e), &mut buf) {
                Some(w) if in_list(KEYWORDS, w) => Role::Keyword,
                Some(w) if in_list(TYPES, w) => Role::Type,
                _ => Role::Plain,
            };
            c.emit(e, role);
        } else if matches!(
            ch,
            b'(' | b')'
                | b','
                | b';'
                | b'.'
                | b'='
                | b'<'
                | b'>'
                | b'+'
                | b'-'
                | b'*'
                | b'/'
                | b'%'
        ) {
            c.emit(c.i + 1, Role::Punct);
        } else {
            c.emit(c.i + 1, Role::Plain);
        }
    }
}
