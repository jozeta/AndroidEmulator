//! CSV export of a query result.

use crate::{Cell, QueryResult};

/// The result as CSV (RFC 4180: comma-separated, CRLF line ends, a header
/// row). Text that a spreadsheet would read as a formula (starting with `=`,
/// `+`, `-`, `@`, tab or carriage return) gets a leading `'`; a field holding
/// a quote, comma, line feed or carriage return is quoted, its quotes doubled.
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

fn text_field(text: &str) -> String {
    let neutral = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_string()
    };
    if neutral.contains(['"', ',', '\n', '\r']) {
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
             \"say \"\"hi\"\", then\nbye\",'\tx\r\n\
             \"'\rx\",-5\r\n\
             1.5,\r\n\
             <blob 3 bytes> 00ff10,plain\r\n"
        );
    }
}
