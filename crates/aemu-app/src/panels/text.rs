//! Device text made plain for the tabs (shell output, logcat tags and
//! messages): it is shown as it is, never interpreted.

#[cfg(test)]
pub use aemu_core::LINE_LIMIT;

/// A line of device text as plain text (see [`aemu_core::sanitize_line`]); a
/// tab is kept for the aligned output of shell commands.
pub fn sanitize(line: String) -> String {
    aemu_core::sanitize_line(&line, true)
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
