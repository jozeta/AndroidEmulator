//! Our own extraction of a folder the device sent as a tar stream.
//!
//! The archive comes from a possibly hostile device, so nothing is trusted:
//! `tar`'s `unpack` is never called. Only regular files and folders are
//! written, below one folder we made, under names that pass `host_component`.
//! Everything else is skipped and counted.

use crate::media::{is_windows_device_name, safe_file_name};
use aemu_adb::TransferLimits;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Most entries (files, folders and links) one archive may hold.
pub(crate) const MAX_ENTRIES: u64 = 100_000;

/// What an extraction did besides writing files.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Extracted {
    /// Regular files written.
    pub files: u64,
    /// Symlinks, hardlinks, devices and other special entries skipped.
    pub links_skipped: u64,
    /// Entries skipped for an unsafe, unexpected or clashing name.
    pub names_skipped: u64,
}

/// Why an extraction stopped.
#[derive(Debug)]
pub(crate) enum UntarError {
    /// More than the byte limit would be written.
    TooLarge,
    /// More than the entry limit.
    TooMany,
    /// The computer's free space fell below the minimum.
    DiskLow,
    /// The archive isn't a readable tar.
    Unreadable(String),
    /// A local file operation failed.
    Io(std::io::Error),
}

/// `c` as a path part on the host, or `None` when the device's name is not a
/// plain name: empty, `.`, `..`, or holding `/`, `\`, `:`, NUL or a control
/// character.
fn host_component(c: &str) -> Option<String> {
    if c.is_empty() || c == "." || c == ".." {
        return None;
    }
    if c.chars()
        .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':' | '\0'))
    {
        return None;
    }
    let stem = c.split('.').next().unwrap_or("").trim_end();
    let awkward = c.contains(['<', '>', '"', '|', '?', '*'])
        || c.ends_with(['.', ' '])
        || is_windows_device_name(stem);
    Some(if awkward {
        safe_file_name(c)
    } else {
        c.to_owned()
    })
}

/// The host path parts of an archive entry's name below `top` (the leading
/// `top` part is dropped, so an empty list is `top` itself); `None` when any
/// part is unsafe or the entry is not below `top`.
fn entry_parts(raw: &[u8], top: &str) -> Option<Vec<String>> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text.strip_suffix('/').unwrap_or(text);
    let mut parts = text.split('/');
    if parts.next()? != top {
        return None;
    }
    parts.map(host_component).collect()
}

fn private_dirs(path: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// A failure that means "that name is taken by something else" (a file where
/// a folder is needed, or the same name twice), not a broken disk.
fn is_clash(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::AlreadyExists
            | std::io::ErrorKind::NotADirectory
            | std::io::ErrorKind::InvalidFilename
    )
}

/// Extracts the tar at `archive` into the existing folder `out`. Every entry
/// must be below `top` (the folder that was asked for); `limits` bounds the
/// bytes written and the free space, `max_entries` the entry count.
pub(crate) fn extract_folder(
    archive: &Path,
    top: &str,
    out: &Path,
    limits: TransferLimits,
    max_entries: u64,
) -> Result<Extracted, UntarError> {
    let file = std::fs::File::open(archive).map_err(UntarError::Io)?;
    let mut tar = tar::Archive::new(file);
    let entries = tar
        .entries()
        .map_err(|e| UntarError::Unreadable(e.to_string()))?;
    let mut done = Extracted::default();
    let (mut count, mut total) = (0u64, 0u64);
    for entry in entries {
        let mut entry = entry.map_err(|e| UntarError::Unreadable(e.to_string()))?;
        count += 1;
        if count > max_entries {
            return Err(UntarError::TooMany);
        }
        let kind = entry.header().entry_type();
        let is_dir = kind.is_dir();
        if !(is_dir || kind.is_file()) {
            done.links_skipped += 1;
            continue;
        }
        let Some(parts) = entry_parts(&entry.path_bytes(), top) else {
            done.names_skipped += 1;
            continue;
        };
        let target: PathBuf = parts.iter().fold(out.to_path_buf(), |p, c| p.join(c));
        if is_dir {
            if !parts.is_empty()
                && let Err(e) = private_dirs(&target)
            {
                if is_clash(&e) {
                    done.names_skipped += 1;
                    continue;
                }
                return Err(UntarError::Io(e));
            }
            continue;
        }
        // The top name itself must be a folder.
        let Some(parent) = target.parent().filter(|_| !parts.is_empty()) else {
            done.names_skipped += 1;
            continue;
        };
        let size = entry.size();
        total = total.saturating_add(size);
        if total > limits.max_bytes {
            return Err(UntarError::TooLarge);
        }
        if aemu_platform::free_space(out).is_ok_and(|free| free < limits.min_free) {
            return Err(UntarError::DiskLow);
        }
        let made = private_dirs(parent).and_then(|()| create_private_file(&target));
        let mut dest = match made {
            Ok(f) => f,
            Err(e) if is_clash(&e) => {
                done.names_skipped += 1;
                continue;
            }
            Err(e) => return Err(UntarError::Io(e)),
        };
        let copied =
            std::io::copy(&mut entry.by_ref().take(size), &mut dest).map_err(UntarError::Io)?;
        if copied != size {
            return Err(UntarError::Unreadable("the archive ends early".into()));
        }
        done.files += 1;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIG: TransferLimits = TransferLimits {
        max_bytes: 1 << 30,
        min_free: 0,
    };

    /// One raw ustar entry (the `tar` crate's builder refuses hostile names).
    fn entry(name: &str, kind: u8, data: &[u8], link: &str, size: Option<u64>) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        let size = size.unwrap_or(data.len() as u64);
        h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        h[156] = kind;
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut v = h.to_vec();
        v.extend_from_slice(data);
        v.resize(v.len().div_ceil(512) * 512, 0);
        v
    }

    fn file(name: &str, data: &[u8]) -> Vec<u8> {
        entry(name, b'0', data, "", None)
    }

    fn dir(name: &str) -> Vec<u8> {
        entry(name, b'5', b"", "", None)
    }

    /// Writes the entries as a tar into a fresh folder; returns (folder, tar, out).
    fn setup(entries: &[Vec<u8>]) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let tar = tmp.path().join("a.tar");
        let mut bytes: Vec<u8> = entries.concat();
        bytes.extend_from_slice(&[0u8; 1024]);
        std::fs::write(&tar, bytes).unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir(&out).unwrap();
        (tmp, tar, out)
    }

    fn all(root: &Path) -> Vec<String> {
        fn walk(dir: &Path, root: &Path, v: &mut Vec<String>) {
            let mut es: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().collect();
            es.sort_by_key(std::fs::DirEntry::file_name);
            for e in es {
                let p = e.path();
                v.push(p.strip_prefix(root).unwrap().display().to_string());
                if std::fs::symlink_metadata(&p).unwrap().is_dir() {
                    walk(&p, root, v);
                }
            }
        }
        let mut v = Vec::new();
        walk(root, root, &mut v);
        v
    }

    #[test]
    fn a_normal_folder_is_extracted_with_private_modes() {
        let (tmp, tar, out) = setup(&[
            dir("top/"),
            file("top/a.txt", b"hello"),
            file("top/deep/er/b.bin", b"xy"),
        ]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert_eq!(
            r,
            Extracted {
                files: 2,
                links_skipped: 0,
                names_skipped: 0
            }
        );
        assert_eq!(all(&out), ["a.txt", "deep", "deep/er", "deep/er/b.bin"]);
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&out.join("a.txt")), 0o600);
            assert_eq!(mode(&out.join("deep/er")), 0o700);
        }
        drop(tmp);
    }

    #[test]
    fn hostile_names_never_escape_and_are_counted() {
        let (tmp, tar, out) = setup(&[
            dir("top/"),
            file("top/../x", b"1"),
            file("top/a\\..\\x", b"2"),
            file("/etc/x", b"3"),
            file("other/x", b"4"),
            file("top/./y", b"5"),
            file("top/c:d", b"6"),
            file("top/e\u{1}f", b"7"),
            file("top//z", b"8"),
            file("top/ok.txt", b"fine"),
        ]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert_eq!(r.files, 1);
        assert_eq!(r.names_skipped, 8);
        assert_eq!(all(&out), ["ok.txt"]);
        // Nothing appeared beside the output folder.
        assert_eq!(all(tmp.path()), ["a.tar", "out", "out/ok.txt"]);
    }

    #[test]
    fn links_and_devices_are_skipped_and_counted() {
        let (_tmp, tar, out) = setup(&[
            dir("top/"),
            entry("top/sym", b'2', b"", "/etc/passwd", None),
            entry("top/hard", b'1', b"", "top/real", None),
            entry("top/dev", b'3', b"", "", None),
            entry("top/fifo", b'6', b"", "", None),
            file("top/real", b"r"),
        ]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert_eq!((r.files, r.links_skipped), (1, 4));
        assert_eq!(all(&out), ["real"]);
    }

    #[test]
    fn a_huge_size_header_is_refused_before_anything_is_read() {
        let (_tmp, tar, out) = setup(&[
            dir("top/"),
            entry("top/big", b'0', b"", "", Some(0o77_777_777_777)),
        ]);
        let limits = TransferLimits::DEFAULT;
        let err = extract_folder(&tar, "top", &out, limits, 100).unwrap_err();
        assert!(matches!(err, UntarError::TooLarge), "{err:?}");
        assert!(!out.join("big").exists());
    }

    #[test]
    fn the_total_size_is_limited_across_files() {
        let (_tmp, tar, out) = setup(&[file("top/a", &[0u8; 600]), file("top/b", &[0u8; 600])]);
        let limits = TransferLimits {
            max_bytes: 1000,
            min_free: 0,
        };
        let err = extract_folder(&tar, "top", &out, limits, 100).unwrap_err();
        assert!(matches!(err, UntarError::TooLarge), "{err:?}");
    }

    #[test]
    fn too_many_entries_stop_the_extraction() {
        let (_tmp, tar, out) = setup(&[
            dir("top/"),
            file("top/1", b""),
            file("top/2", b""),
            file("top/3", b""),
        ]);
        let err = extract_folder(&tar, "top", &out, BIG, 3).unwrap_err();
        assert!(matches!(err, UntarError::TooMany), "{err:?}");
        assert!(extract_folder(&tar, "top", &out, BIG, 4).is_ok());
    }

    #[test]
    fn low_disk_space_stops_the_extraction() {
        let (_tmp, tar, out) = setup(&[file("top/a", b"x")]);
        let limits = TransferLimits {
            max_bytes: u64::MAX,
            min_free: u64::MAX,
        };
        let err = extract_folder(&tar, "top", &out, limits, 100).unwrap_err();
        assert!(matches!(err, UntarError::DiskLow), "{err:?}");
    }

    #[test]
    fn windows_device_names_are_mapped_and_clashes_skipped() {
        let (_tmp, tar, out) = setup(&[
            file("top/con.txt", b"1"),
            file("top/COM1", b"2"),
            file("top/same", b"3"),
            file("top/same", b"4"),
            file("top/same/inner", b"5"),
        ]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert_eq!((r.files, r.names_skipped), (3, 2));
        assert_eq!(all(&out), ["_COM1", "_con.txt", "same"]);
        assert_eq!(std::fs::read(out.join("same")).unwrap(), b"3");
    }

    #[test]
    fn the_top_name_must_be_a_folder() {
        let (_tmp, tar, out) = setup(&[file("top", b"data")]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert_eq!((r.files, r.names_skipped), (0, 1));
        assert!(all(&out).is_empty());
    }

    #[test]
    fn garbage_is_not_a_tar() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = tmp.path().join("a.tar");
        std::fs::write(&tar, vec![b'x'; 2048]).unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let err = extract_folder(&tar, "top", &out, BIG, 100).unwrap_err();
        assert!(matches!(err, UntarError::Unreadable(_)), "{err:?}");
    }
}
