//! Device text made plain: shown as it is, never interpreted.

/// Characters of a line kept; the rest is cut.
pub const LINE_LIMIT: usize = 4_000;

/// Characters that show nothing but change how text reads: every format
/// character (Unicode category Cf: direction marks and overrides, zero-width
/// characters, the byte order mark, soft hyphens, tag characters, the
/// invisible operators, prepended number marks and the interlinear
/// annotation and musical format controls), the combining grapheme joiner
/// and the Unicode line and paragraph separators. Variation selectors stay:
/// they can't hide text, and dropping them would break emoji presentation.
/// Shown device text drops them ([`sanitize_line`]) and a file name may not
/// hold them (`valid_entry_name`); aemu-sqlite keeps a copy that a test in
/// aemu-core holds equal.
pub fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// `text` with every invisible format character (a direction override, a
/// zero-width space) written out as `\u{...}`, so a name or a link target
/// can't hide what it is or pass for another; at most `max` characters of
/// `text` are read. Control characters are left for [`sanitize_line`],
/// which a caller runs on the result before showing it.
pub fn escape_invisible(text: &str, max: usize) -> String {
    let mut shown = String::with_capacity(text.len().min(max * 4));
    for c in text.chars().take(max) {
        if is_invisible_format(c) {
            shown.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            shown.push(c);
        }
    }
    shown
}

/// A line of device text as plain text: control characters (an escape
/// sequence's ESC included) become their visible "control picture", text
/// direction overrides and other invisible format characters are dropped,
/// and a line longer than [`LINE_LIMIT`] characters is cut (with `…`). A tab
/// is kept when `keep_tab` is set; otherwise it becomes a picture too (so is
/// a line break, if the text holds one).
pub fn sanitize_line(line: &str, keep_tab: bool) -> String {
    let plain = line
        .chars()
        .filter(|c| !is_invisible_format(*c))
        .map(|c| match c {
            '\t' if keep_tab => c,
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

/// Several lines of device text (an error's details): each line made plain
/// as by [`sanitize_line`] (tabs kept), line breaks kept.
pub fn sanitize_text(text: &str) -> String {
    text.lines()
        .map(|l| sanitize_line(l, true))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_invisible_writes_out_format_characters_only() {
        assert_eq!(escape_invisible("a\u{202e}b", 10), "a\\u{202e}b");
        assert_eq!(escape_invisible("x\u{200b}", 10), "x\\u{200b}");
        // Control characters are left for sanitize_line; the cap counts
        // characters of the input.
        assert_eq!(escape_invisible("a\nb", 10), "a\nb");
        assert_eq!(escape_invisible("abcdef", 3), "abc");
        assert_eq!(
            sanitize_line(&escape_invisible("a\u{202e}\u{1b}", 10), false),
            "a\\u{202e}\u{241b}"
        );
    }

    #[test]
    fn plain_text_is_kept_as_it_is() {
        assert_eq!(
            sanitize_line("uid=0(root)\tgid=0", true),
            "uid=0(root)\tgid=0"
        );
        assert_eq!(sanitize_line("", true), "");
    }

    #[test]
    fn single_line_text_has_no_tab_or_line_break_left() {
        assert_eq!(
            sanitize_line("a\tb\nc\rd", false),
            "a\u{2409}b\u{240a}c\u{240d}d"
        );
    }

    #[test]
    fn controls_become_visible_and_invisible_marks_go() {
        assert_eq!(
            sanitize_line("\u{1b}[0m\u{0}\u{7f}", true),
            "\u{241b}[0m\u{2400}\u{2421}"
        );
        assert_eq!(
            sanitize_line("a\u{202e}b\u{feff}c\u{85}", true),
            "abc\u{fffd}"
        );
        let long = sanitize_line(&"a".repeat(LINE_LIMIT + 1), true);
        assert_eq!(long.chars().count(), LINE_LIMIT + 1);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn more_invisible_characters_go() {
        for c in [
            '\u{2028}',
            '\u{2029}',
            '\u{ad}',
            '\u{34f}',
            '\u{180e}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
            '\u{2060}',
            '\u{206a}',
            '\u{206f}',
        ] {
            assert_eq!(
                sanitize_line(&format!("a{c}b"), true),
                "ab",
                "{:x}",
                c as u32
            );
        }
        // Emoji presentation keeps its selector.
        assert_eq!(sanitize_line("\u{2764}\u{fe0f}", true), "\u{2764}\u{fe0f}");
        assert_eq!(
            sanitize_line("a\u{2027}\u{2030}\u{e0080}", true),
            "a\u{2027}\u{2030}\u{e0080}"
        );
    }

    #[test]
    fn multi_line_text_keeps_its_lines_and_tabs() {
        assert_eq!(
            sanitize_text("one\u{1b}\n\ttwo\u{202e}\nthree"),
            "one\u{241b}\n\ttwo\nthree"
        );
    }
}
