//! Free disk space lookup.

use std::io;
use std::path::Path;

/// The app stops writing large local copies (device transfers, spilled
/// traffic bodies) when less than this is free on the volume: 1 GiB.
pub const MIN_FREE_DISK: u64 = 1024 * 1024 * 1024;

/// Bytes available to this user on the volume holding `path`.
///
/// The path itself may not exist yet; the nearest existing ancestor is used.
pub fn free_space(path: &Path) -> io::Result<u64> {
    let mut current = path;
    loop {
        if current.exists() {
            return fs4::available_space(current);
        }
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => current = parent,
            _ => return fs4::available_space(Path::new(".")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_space_of_missing_dir_uses_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("a").join("b").join("c");
        let existing = free_space(dir.path()).unwrap();
        let via_missing = free_space(&missing).unwrap();
        assert!(via_missing > 0);
        // Same volume, so the two readings are close to each other.
        assert!(existing.abs_diff(via_missing) < 1024 * 1024 * 1024);
    }
}
