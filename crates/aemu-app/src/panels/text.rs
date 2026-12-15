//! Device text made plain for the tabs (shell output, logcat tags and
//! messages): it is shown as it is, never interpreted.

/// Characters of a line kept; the rest is cut.
pub const LINE_LIMIT: usize = 4_000;

/// Characters that show nothing but change how text reads: direction marks and
/// overrides, zero-width characters, the byte order mark.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{061c}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// A line of device text as plain text: control characters (an escape
/// sequence's ESC included) become their visible "control picture", text
/// direction overrides and other invisible format characters are dropped,
/// and a line longer than [`LINE_LIMIT`] characters is cut (with `…`).
pub fn sanitize(line: String) -> String {
    let plain = line
        .chars()
        .filter(|c| !is_invisible_format(*c))
        .map(|c| match c {
            '\t' => c,
            '\u{7f}' => '\u{2421}',
            c if c.is_control() && (c as u32) < 0x20 => {
                char::from_u32(0x2400 + c as u32).unwrap_or('\u{fffd}')
            }
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .take(LINE_LIMIT + 1);
    let mut text: String = plain.collect();
    if text.chars().count() > LINE_LIMIT {
        text = text.chars().take(LINE_LIMIT).collect();
        text.push('…');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_kept_as_it_is() {
        assert_eq!(sanitize("uid=0(root)\tgid=0".into()), "uid=0(root)\tgid=0");
        assert_eq!(sanitize(String::new()), "");
    }

    #[test]
    fn controls_become_visible_and_invisible_marks_go() {
        assert_eq!(
            sanitize("\u{1b}[0m\u{0}\u{7f}".into()),
            "\u{241b}[0m\u{2400}\u{2421}"
        );
        assert_eq!(sanitize("a\u{202e}b\u{feff}c\u{85}".into()), "abc\u{fffd}");
        let long = sanitize("a".repeat(LINE_LIMIT + 1));
        assert_eq!(long.chars().count(), LINE_LIMIT + 1);
        assert!(long.ends_with('…'));
        assert_eq!(sanitize("a".repeat(LINE_LIMIT)).chars().count(), LINE_LIMIT);
    }
}
