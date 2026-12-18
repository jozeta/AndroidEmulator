//! The answers of the search's and the strings scan's first device command
//! (see `searchcmd`). They are device output, so hostile input: read
//! without indexing, refused when they aren't exactly one of the forms.
#![deny(clippy::indexing_slicing)]

use super::search::search_root_refused;
use aemu_adb::validate_remote_path;

/// What the resolve script said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// Not there, or not a file or folder.
    Missing,
    /// There, but the device's user can't read it.
    Unreadable,
    /// `/`, `/proc`, `/sys` or `/dev`, as resolved.
    Refused,
    Found {
        folder: bool,
        /// The resolved path (absolute, plain).
        path: String,
        /// The device sends only the files to search.
        filtered: bool,
        /// Files to send, and files over the largest size (filtered only).
        candidates: Option<u64>,
        large: Option<u64>,
    },
}

fn count(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The resolve script's answer (the marker taken off), or `None` when it
/// isn't one.
pub(crate) fn parse_resolved(body: &[u8]) -> Option<Resolved> {
    match body {
        b"N" => return Some(Resolved::Missing),
        b"U" => return Some(Resolved::Unreadable),
        b"R" => return Some(Resolved::Refused),
        _ => {}
    }
    let mut parts = body.split(|b| *b == 0);
    let (Some(kind), Some(path), Some(mode), Some(n), Some(l), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    let folder = match kind {
        b"d" => true,
        b"f" => false,
        _ => return None,
    };
    let path = std::str::from_utf8(path).ok()?;
    if validate_remote_path(path).is_err() || path.chars().any(char::is_control) {
        return None;
    }
    if search_root_refused(path) {
        return Some(Resolved::Refused);
    }
    let filtered = match mode {
        b"f" => true,
        b"w" => false,
        _ => return None,
    };
    let (candidates, large) = if filtered {
        (Some(count(n)?), Some(count(l)?))
    } else {
        (None, None)
    };
    Some(Resolved::Found {
        folder,
        path: path.to_owned(),
        filtered,
        candidates,
        large,
    })
}

/// What the strings pre-check said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileCheck {
    /// Not there, or not a regular file.
    Missing,
    /// The device's user can't read it.
    Unreadable,
    /// Its size in bytes, when it was checked.
    Size(u64),
}

/// The strings pre-check's answer (the marker taken off): `N`, `U` or
/// `S<size>`.
pub(crate) fn parse_file_check(body: &[u8]) -> Option<FileCheck> {
    match body {
        b"N" => Some(FileCheck::Missing),
        b"U" => Some(FileCheck::Unreadable),
        _ => count(body.strip_prefix(b"S")?).map(FileCheck::Size),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_check_forms() {
        assert_eq!(parse_file_check(b"N"), Some(FileCheck::Missing));
        assert_eq!(parse_file_check(b"U"), Some(FileCheck::Unreadable));
        assert_eq!(parse_file_check(b"S123"), Some(FileCheck::Size(123)));
        for bad in [
            &b""[..],
            b"S",
            b"S-1",
            b"S 1x",
            b"X",
            b"S99999999999999999999999",
        ] {
            assert_eq!(parse_file_check(bad), None, "{bad:?}");
        }
        assert_eq!(parse_resolved(b"U"), Some(Resolved::Unreadable));
        assert_eq!(parse_resolved(b"d\x00/sdcard\x00f\x00+1\x000"), None);
    }

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn file_check_random_never_panics() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..20_000 {
            let len = (xorshift(&mut state) % 32) as usize;
            let body: Vec<u8> = (0..len).map(|_| xorshift(&mut state) as u8).collect();
            let _ = parse_file_check(&body);
        }
    }
}
