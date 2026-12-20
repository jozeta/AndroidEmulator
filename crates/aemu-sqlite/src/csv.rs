//! CSV export of a query result.

use crate::{Cell, QueryResult};

/// The result as CSV (RFC 4180: comma-separated, CRLF line ends, a header
/// row). Text that a spreadsheet would read as a formula (starting with `=`,
/// `+`, `-`, `@`, tab or carriage return) gets a leading `'`; a field holding
/// a quote, comma, semicolon, tab, line feed or carriage return is quoted,
/// its quotes doubled, so a spreadsheet that splits on `;` or tab can't
/// start a new cell (and a formula) inside it.
pub fn to_csv(result: &QueryResult) -> String {
    let mut out = String::new();
    write_row(&mut out, result.columns.iter().map(|c| text_field(c)));
    for row in &result.rows {
        write_row(&mut out, row.iter().map(cell_field));
    }
    out
}

fn write_row(out: &mut String, fields: impl Iterator<Item = String>) {
    for (i, field) in fields.enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&field);
    }
    out.push_str("\r\n");
}

fn cell_field(cell: &Cell) -> String {
    match cell {
        Cell::Null => String::new(),
        Cell::Int(i) => i.to_string(),
        Cell::Real(f) => f.to_string(),
        Cell::Text(t) => text_field(t),
        Cell::Blob { len, preview } => text_field(&format!("<blob {len} bytes> {preview}")),
    }
}

/// The length in bytes [`to_csv`] gives for `result`, without building it
/// (to tell whether an export fits before anyone asks for one).
pub fn csv_len(result: &QueryResult) -> usize {
    let row = |fields: &mut dyn Iterator<Item = usize>| {
        let (n, bytes) = fields.fold((0usize, 0usize), |(n, b), len| (n + 1, b + len));
        bytes + n.saturating_sub(1) + 2
    };
    let header = row(&mut result.columns.iter().map(|c| text_len(c)));
    let rows: usize = result
        .rows
        .iter()
        .map(|r| row(&mut r.iter().map(cell_len)))
        .sum();
    header + rows
}

fn cell_len(cell: &Cell) -> usize {
    match cell {
        Cell::Text(t) => text_len(t),
        other => cell_field(other).len(),
    }
}

/// Starts that a spreadsheet reads as a formula: such text gets a `'`.
const FORMULA_STARTS: [char; 6] = ['=', '+', '-', '@', '\t', '\r'];
/// Characters that make a field quoted.
const QUOTED: [char; 6] = ['"', ',', ';', '\t', '\n', '\r'];

/// `text_field(text).len()`.
fn text_len(text: &str) -> usize {
    let prefix = usize::from(text.starts_with(FORMULA_STARTS));
    let quotes = if text.contains(QUOTED) {
        2 + text.matches('"').count()
    } else {
        0
    };
    text.len() + prefix + quotes
}

/// One text cell as [`to_csv`] writes it (the formula guard and the
/// quoting), for other CSV exports of untrusted text.
pub fn csv_text(text: &str) -> String {
    text_field(text)
}

fn text_field(text: &str) -> String {
    let neutral = if text.starts_with(FORMULA_STARTS) {
        format!("'{text}")
    } else {
        text.to_string()
    };
    if neutral.contains(QUOTED) {
        format!("\"{}\"", neutral.replace('"', "\"\""))
    } else {
        neutral
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cell;

    #[test]
    fn csv_neutralises_formulas_and_quotes() {
        let text = |s: &str| Cell::Text(s.into());
        let result = QueryResult {
            columns: vec!["=cmd".into(), "b".into()],
            rows: vec![
                vec![text("=1+1"), text("+x")],
                vec![text("-1+2"), text("@s")],
                vec![text("say \"hi\", then\nbye"), text("\tx")],
                vec![text("\rx"), Cell::Int(-5)],
                vec![Cell::Real(1.5), Cell::Null],
                vec![
                    Cell::Blob {
                        len: 3,
                        preview: "00ff10".into(),
                    },
                    text("plain"),
                ],
            ],
            truncated: false,
        };
        assert_eq!(
            to_csv(&result),
            "'=cmd,b\r\n\
             '=1+1,'+x\r\n\
             '-1+2,'@s\r\n\
             \"say \"\"hi\"\", then\nbye\",\"'\tx\"\r\n\
             \"'\rx\",-5\r\n\
             1.5,\r\n\
             <blob 3 bytes> 00ff10,plain\r\n"
        );
    }

    #[test]
    fn the_csv_length_is_known_without_building_it() {
        let text = |s: &str| Cell::Text(s.into());
        let result = QueryResult {
            columns: vec!["=a".into(), "b;c".into(), "plain".into()],
            rows: vec![
                vec![text("say \"hi\""), text("-1"), Cell::Null],
                vec![Cell::Int(-12), Cell::Real(0.25), text("x\ty")],
                vec![
                    Cell::Blob {
                        len: 2,
                        preview: "00ff".into(),
                    },
                    text("ü,\r\n"),
                    text(""),
                ],
            ],
            truncated: false,
        };
        assert_eq!(csv_len(&result), to_csv(&result).len());
        let empty = QueryResult {
            columns: vec![],
            rows: vec![],
            truncated: false,
        };
        assert_eq!(csv_len(&empty), to_csv(&empty).len());
    }

    #[test]
    fn semicolons_and_tabs_keep_a_field_whole() {
        // Spreadsheets that split on `;` or tab would start a new cell, and
        // a formula after the split would run: such fields are quoted.
        let text = |s: &str| Cell::Text(s.into());
        let result = QueryResult {
            columns: vec!["a;b".into()],
            rows: vec![vec![text("a;=1+1")], vec![text("a\t=1+1")]],
            truncated: false,
        };
        assert_eq!(to_csv(&result), "\"a;b\"\r\n\"a;=1+1\"\r\n\"a\t=1+1\"\r\n");
    }
}
