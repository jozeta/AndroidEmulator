//! Bounded text helpers shared by the parsers.

/// `s` cut to at most `max` chars.
pub(crate) fn cut_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((end, _)) => s.get(..end).unwrap_or_default().to_owned(),
        None => s.to_owned(),
    }
}

/// `s` cut to at most `max` bytes, on a char boundary.
pub(crate) fn cut_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default()
}

/// Device text made plain (`aemu_adb::sanitize_line`: control characters
/// become their visible pictures, direction overrides and other invisible
/// format characters are dropped), at most `max` chars.
pub(crate) fn plain_chars(s: &str, max: usize) -> String {
    aemu_adb::sanitize_line(&cut_chars(s, max), false)
}

/// Device text made plain, at most `max` bytes.
pub(crate) fn plain_bytes(s: &str, max: usize) -> String {
    let plain = aemu_adb::sanitize_line(cut_bytes(s, max), false);
    cut_bytes(&plain, max).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cuts_on_char_boundaries() {
        assert_eq!(cut_chars("ééé", 2), "éé");
        assert_eq!(cut_chars("ab", 5), "ab");
        assert_eq!(cut_bytes("ééé", 3), "é");
        assert_eq!(cut_bytes("abc", 3), "abc");
        assert_eq!(cut_bytes("é", 1), "");
    }
}
