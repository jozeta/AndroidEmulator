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
use std::sync::atomic::{AtomicBool, Ordering};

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
    /// The archive turned unreadable or ended early after valid entries;
    /// what was extracted before that is kept.
    pub stopped_early: bool,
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
    /// The computer's free space could not be read.
    FreeSpaceUnknown,
    /// The archive holds no entry at all (an unreadable or missing folder).
    Empty,
    /// The archive isn't a readable tar.
    Unreadable(String),
    /// A local file operation failed.
    Io(std::io::Error),
    /// The extraction was cancelled.
    Cancelled,
}

/// Extensions (lower case) that Windows Explorer or macOS Finder act on when
/// a folder is opened or the file is: shortcuts, search and library files
/// (they can reach a network path and leak credentials), themes, scripts and
/// programs. Such a file is written with `.txt` added, so it stays plain text.
const AUTO_RUN_EXTENSIONS: &[&str] = &[
    ".lnk",
    ".url",
    ".website",
    ".scf",
    ".library-ms",
    ".searchconnector-ms",
    ".search-ms",
    ".settingcontent-ms",
    ".theme",
    ".themepack",
    ".appref-ms",
    ".pif",
    ".scr",
    ".exe",
    ".com",
    ".bat",
    ".cmd",
    ".msi",
    ".msp",
    ".hta",
    ".cpl",
    ".msc",
    ".reg",
    ".vbs",
    ".vbe",
    ".wsf",
    ".wsh",
    ".terminal",
    ".command",
];

/// Whether the final host `name` is one that is acted on by itself (see
/// [`AUTO_RUN_EXTENSIONS`], and the folder settings file `desktop.ini`).
fn is_auto_run_name(name: &str) -> bool {
    let lower = name.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    lower == "desktop.ini" || AUTO_RUN_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

/// `c` as a path part on the host, or `None` when the device's name is not a
/// plain name: empty, `.`, `..`, or holding `/`, `\`, `:`, NUL or a control
/// character. Awkward names (Windows device names, reserved characters,
/// trailing dots or spaces) are mapped and cut first; a name that is then one
/// of [`AUTO_RUN_EXTENSIONS`] (or `desktop.ini`) gets `.txt` added.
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
    // The name that will be written comes first (mapped and cut); only then
    // is it looked at, so a cut can't leave an extension unseen or hide one.
    let name = if awkward {
        safe_file_name(c)
    } else {
        c.to_owned()
    };
    Some(if is_auto_run_name(&name) {
        format!("{name}.txt")
    } else {
        name
    })
}

/// The host path parts of an archive entry's name below `top` (the leading
/// `top` part is dropped, so an empty list is `top` itself); `None` when any
/// part is unsafe or the entry is not below `top`. One leading `./` is
/// accepted (the folder is archived as `./<name>`).
fn entry_parts(raw: &[u8], top: &str) -> Option<Vec<String>> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text.strip_prefix("./").unwrap_or(text);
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

pub(crate) fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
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

/// Longest GNU long-name or PAX header the walk will read.
const MAX_EXTENSION: u64 = 64 * 1024;

/// The data of an extension entry, refused when it is larger than
/// [`MAX_EXTENSION`] before anything is read.
fn read_extension<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<Vec<u8>, UntarError> {
    let size = entry.size();
    if size > MAX_EXTENSION {
        return Err(UntarError::Unreadable(
            "a name header in the archive is too large".into(),
        ));
    }
    let mut data = Vec::new();
    let got = entry
        .by_ref()
        .take(size)
        .read_to_end(&mut data)
        .map_err(|e| UntarError::Unreadable(e.to_string()))?;
    if got as u64 != size {
        return Err(UntarError::Unreadable("the archive ends early".into()));
    }
    Ok(data)
}

/// The `path` of a PAX header's records (`<len> <key>=<value>\n`). Records
/// that change the size or describe sparse files are refused: the walk must
/// see exactly the sizes the headers state.
fn pax_path(mut data: &[u8]) -> Result<Option<Vec<u8>>, UntarError> {
    let bad = || UntarError::Unreadable("a PAX header is malformed".into());
    let mut path = None;
    while !data.is_empty() {
        let space = data.iter().position(|b| *b == b' ').ok_or_else(bad)?;
        let len: usize = std::str::from_utf8(&data[..space])
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or_else(bad)?;
        if len <= space + 1 || len > data.len() {
            return Err(bad());
        }
        let record = data[space + 1..len].strip_suffix(b"\n").ok_or_else(bad)?;
        data = &data[len..];
        let eq = record.iter().position(|b| *b == b'=').ok_or_else(bad)?;
        let (key, value) = (&record[..eq], &record[eq + 1..]);
        if key == b"size" || key.starts_with(b"GNU.sparse") {
            return Err(UntarError::Unreadable(
                "a PAX header changes the size".into(),
            ));
        }
        if key == b"path" {
            path = Some(value.to_vec());
        }
    }
    Ok(path)
}

/// Whether an ancestor of `target` below `out` is something other than a
/// folder (a file made earlier): Windows reports that as several different
/// errors, so the reason is read from the disk, not from the error kind.
fn parent_blocked(out: &Path, target: &Path) -> bool {
    let mut dir = target.parent();
    while let Some(d) = dir.filter(|d| *d != out && d.starts_with(out)) {
        if std::fs::symlink_metadata(d).is_ok_and(|m| !m.is_dir()) {
            return true;
        }
        dir = d.parent();
    }
    false
}

/// Extracts the tar at `archive` into the existing folder `out`. Every entry
/// must be below `top` (the folder that was asked for); `limits` bounds the
/// bytes written and the free space, `max_entries` the entry count. An
/// archive that turns unreadable after valid entries keeps what was written
/// and says so in [`Extracted::stopped_early`].
#[cfg(test)]
pub(crate) fn extract_folder(
    archive: &Path,
    top: &str,
    out: &Path,
    limits: TransferLimits,
    max_entries: u64,
) -> Result<Extracted, UntarError> {
    extract_folder_cancellable(
        archive,
        top,
        out,
        limits,
        max_entries,
        &AtomicBool::new(false),
    )
}

/// [`extract_folder`] that stops with [`UntarError::Cancelled`] soon after
/// `cancel` is set: between entries and every [`CHECK_EVERY`] bytes of a file.
pub(crate) fn extract_folder_cancellable(
    archive: &Path,
    top: &str,
    out: &Path,
    limits: TransferLimits,
    max_entries: u64,
    cancel: &AtomicBool,
) -> Result<Extracted, UntarError> {
    let env = Env {
        free: &aemu_platform::free_space,
        chunk: CHECK_EVERY,
        cancel: Some(cancel),
    };
    extract_folder_with(archive, top, out, limits, max_entries, &env)
}

/// How many bytes of one file are copied between two looks at the free space.
const CHECK_EVERY: u64 = 64 * 1024 * 1024;

/// What the extraction asks of its surroundings (replaced in tests).
pub(crate) struct Env<'a> {
    /// Reads the free space of the volume holding a path.
    pub free: aemu_adb::FreeSpace<'a>,
    /// Bytes copied between two looks at the free space.
    pub chunk: u64,
    /// Set to stop the extraction.
    pub cancel: Option<&'a AtomicBool>,
}

impl Env<'_> {
    fn check_cancel(&self) -> Result<(), UntarError> {
        match self.cancel {
            Some(c) if c.load(Ordering::SeqCst) => Err(UntarError::Cancelled),
            _ => Ok(()),
        }
    }
}

/// What the walk has done so far.
#[derive(Default)]
struct Progress {
    done: Extracted,
    /// Entries (other than name headers) read so far.
    seen: u64,
}

pub(crate) fn extract_folder_with(
    archive: &Path,
    top: &str,
    out: &Path,
    limits: TransferLimits,
    max_entries: u64,
    env: &Env<'_>,
) -> Result<Extracted, UntarError> {
    let mut progress = Progress::default();
    match walk(archive, top, out, limits, max_entries, env, &mut progress) {
        Ok(()) if progress.seen == 0 => Err(UntarError::Empty),
        Ok(()) => {
            // A complete tar ends with two zero blocks; anything else was cut.
            progress.done.stopped_early = !ends_with_zero_blocks(archive);
            Ok(progress.done)
        }
        Err(UntarError::Unreadable(_)) if progress.seen > 0 => {
            progress.done.stopped_early = true;
            Ok(progress.done)
        }
        Err(e) => Err(e),
    }
}

/// Whether the file's last 1024 bytes exist and are all zero (a tar's end mark).
fn ends_with_zero_blocks(archive: &Path) -> bool {
    use std::io::{Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(archive) else {
        return false;
    };
    let mut tail = [0u8; 1024];
    f.seek(SeekFrom::End(-1024))
        .and_then(|_| f.read_exact(&mut tail))
        .is_ok()
        && tail.iter().all(|b| *b == 0)
}

/// Whether `size` more bytes would leave less than the floor free. A free
/// space that can't be read counts as below it.
fn check_room(
    env: &Env<'_>,
    out: &Path,
    limits: TransferLimits,
    size: u64,
) -> Result<(), UntarError> {
    match (env.free)(out) {
        Ok(free) if free >= limits.min_free.saturating_add(size) => Ok(()),
        Ok(_) => Err(UntarError::DiskLow),
        Err(_) => Err(UntarError::FreeSpaceUnknown),
    }
}

/// Copies exactly `size` bytes of `entry` to `dest`, looking at the free space
/// before every `env.chunk` bytes. Returns the bytes copied.
fn copy_checked<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    dest: &mut std::fs::File,
    size: u64,
    out: &Path,
    limits: TransferLimits,
    env: &Env<'_>,
) -> Result<u64, UntarError> {
    let mut copied = 0u64;
    while copied < size {
        env.check_cancel()?;
        check_room(env, out, limits, size - copied)?;
        let step = (size - copied).min(env.chunk.max(1));
        let n = std::io::copy(&mut entry.by_ref().take(step), dest).map_err(UntarError::Io)?;
        copied += n;
        if n < step {
            break;
        }
    }
    Ok(copied)
}

fn walk(
    archive: &Path,
    top: &str,
    out: &Path,
    limits: TransferLimits,
    max_entries: u64,
    env: &Env<'_>,
    progress: &mut Progress,
) -> Result<(), UntarError> {
    let Progress { done, seen } = progress;
    let unreadable = |e: std::io::Error| UntarError::Unreadable(e.to_string());
    let file = std::fs::File::open(archive).map_err(UntarError::Io)?;
    let mut tar = tar::Archive::new(file);
    // Raw entries: the name headers (GNU long name, PAX) are read here, with
    // a size limit, and nowhere else.
    let entries = tar.entries().map_err(unreadable)?.raw(true);
    let (mut count, mut total) = (0u64, 0u64);
    let (mut long_name, mut path_record): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    for entry in entries {
        env.check_cancel()?;
        let mut entry = entry.map_err(unreadable)?;
        count += 1;
        if count > max_entries {
            return Err(UntarError::TooMany);
        }
        let kind = entry.header().entry_type();
        if kind.is_gnu_longname() {
            let data = read_extension(&mut entry)?;
            let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
            long_name = Some(data[..end].to_vec());
            continue;
        }
        if kind.is_pax_local_extensions() {
            path_record = pax_path(&read_extension(&mut entry)?)?;
            continue;
        }
        if kind.is_gnu_longlink() || kind.is_pax_global_extensions() {
            read_extension(&mut entry)?;
            continue;
        }
        if kind.is_gnu_sparse() {
            return Err(UntarError::Unreadable(
                "sparse files aren't supported".into(),
            ));
        }
        *seen += 1;
        let name = path_record
            .take()
            .or_else(|| long_name.take())
            .unwrap_or_else(|| entry.path_bytes().into_owned());
        long_name = None;
        let is_dir = kind.is_dir();
        if !(is_dir || kind.is_file()) {
            done.links_skipped += 1;
            continue;
        }
        let Some(parts) = entry_parts(&name, top) else {
            done.names_skipped += 1;
            continue;
        };
        let target: PathBuf = parts.iter().fold(out.to_path_buf(), |p, c| p.join(c));
        if is_dir {
            if !parts.is_empty()
                && let Err(e) = private_dirs(&target)
            {
                if is_clash(&e) || parent_blocked(out, &target) {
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
        check_room(env, out, limits, size)?;
        let made = private_dirs(parent).and_then(|()| create_private_file(&target));
        let mut dest = match made {
            Ok(f) => f,
            Err(e) if is_clash(&e) || parent_blocked(out, &target) => {
                done.names_skipped += 1;
                continue;
            }
            Err(e) => return Err(UntarError::Io(e)),
        };
        let copied = copy_checked(&mut entry, &mut dest, size, out, limits, env)?;
        if copied != size {
            drop(dest);
            let _ = std::fs::remove_file(&target);
            return Err(UntarError::Unreadable("the archive ends early".into()));
        }
        done.files += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIG: TransferLimits = TransferLimits {
        max_bytes: 1 << 30,
        min_free: 0,
        idle: None,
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
                names_skipped: 0,
                stopped_early: false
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
            idle: None,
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
            idle: None,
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
    fn windows_shell_link_names_get_a_txt_suffix() {
        for (raw, want) in [
            ("a.url", "a.url.txt"),
            ("b.scf", "b.scf.txt"),
            ("c.library-ms", "c.library-ms.txt"),
            ("d.searchConnector-ms", "d.searchConnector-ms.txt"),
            ("E.URL", "E.URL.txt"),
            ("f.SearchConnector-MS", "f.SearchConnector-MS.txt"),
        ] {
            assert_eq!(host_component(raw).as_deref(), Some(want), "{raw}");
        }
        for same in ["a.txt", "url", "x.urls", "notes.scf.bak", "x.library"] {
            assert_eq!(host_component(same).as_deref(), Some(same), "{same}");
        }
    }

    #[test]
    fn auto_run_names_are_kept_as_text_after_all_mapping() {
        for (raw, want) in [
            ("a.url.", "a.url.txt"),
            ("a.url ", "a.url.txt"),
            ("a.url?", "a.url_"),
            ("A.URL", "A.URL.txt"),
            ("run.LNK", "run.LNK.txt"),
            ("x.terminal", "x.terminal.txt"),
            ("x.command", "x.command.txt"),
            ("setup.exe", "setup.exe.txt"),
            ("a.searchConnector-ms", "a.searchConnector-ms.txt"),
            ("desktop.ini", "desktop.ini.txt"),
            ("Desktop.INI", "Desktop.INI.txt"),
        ] {
            assert_eq!(host_component(raw).as_deref(), Some(want), "{raw}");
        }
        for same in ["a.js", "a.ps1", "a.webloc", "a.desktop", "notdesktop.ini"] {
            assert_eq!(host_component(same).as_deref(), Some(same), "{same}");
        }
        // A long awkward name is cut first, then the extension is looked at
        // on the name that will be written.
        let cut = format!("{}.lnk?", "a".repeat(96));
        assert_eq!(
            host_component(&cut).as_deref(),
            Some(format!("{}.lnk.txt", "a".repeat(96)).as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn extracted_files_never_get_an_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let mut e = file("top/run.sh", b"x");
        e[100..107].copy_from_slice(b"0000755");
        e[148..156].copy_from_slice(b"        ");
        let sum: u32 = e[..512].iter().map(|b| u32::from(*b)).sum();
        e[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let (_tmp, tar, out) = setup(&[e]);
        extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        let mode = std::fs::metadata(out.join("run.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0, "{mode:o}");
    }

    #[test]
    fn superscript_device_names_are_mapped() {
        let (_tmp, tar, out) =
            setup(&[file("top/COM\u{b9}", b"1"), file("top/lpt\u{b2}.txt", b"2")]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert_eq!(r.files, 2);
        assert_eq!(all(&out), ["COM_", "lpt_.txt"]);
    }

    #[test]
    fn the_top_name_must_be_a_folder() {
        let (_tmp, tar, out) = setup(&[file("top", b"data")]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert_eq!((r.files, r.names_skipped), (0, 1));
        assert!(all(&out).is_empty());
    }

    /// A PAX record `<len> <key>=<value>\n` (the length counts itself).
    fn pax(key: &str, value: &str) -> Vec<u8> {
        let rest = format!(" {key}={value}\n");
        let mut len = rest.len() + 1;
        while format!("{len}{rest}").len() != len {
            len += 1;
        }
        format!("{len}{rest}").into_bytes()
    }

    #[test]
    fn long_name_and_pax_headers_name_the_entry_and_are_checked() {
        let (_tmp, tar, out) = setup(&[
            dir("top/"),
            entry("././@LongLink", b'L', b"top/../x\0", "", None),
            file("top/innocent1", b"1"),
            entry("././@LongLink", b'L', b"top/a\\..\\x\0", "", None),
            file("top/innocent2", b"2"),
            entry("pax", b'x', &pax("path", "../x"), "", None),
            file("top/innocent3", b"3"),
            entry("pax", b'x', &pax("path", "top/../../y"), "", None),
            file("top/innocent4", b"4"),
            // The long name is honoured when it is fine.
            entry("././@LongLink", b'L', b"top/long.txt\0", "", None),
            file("top/short", b"5"),
            entry("pax", b'x', &pax("path", "top/viapax.txt"), "", None),
            file("top/other", b"6"),
        ]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert_eq!((r.files, r.names_skipped), (2, 4), "{r:?}");
        assert_eq!(all(&out), ["long.txt", "viapax.txt"]);
    }

    #[test]
    fn oversized_name_headers_are_refused_without_reading_them() {
        for kind in *b"LxgK" {
            // Declared size 2 GiB: refused from the header alone.
            let (_tmp, tar, out) = setup(&[entry("h", kind, b"", "", Some(0o20_000_000_000))]);
            let err = extract_folder(&tar, "top", &out, BIG, 100).unwrap_err();
            assert!(
                matches!(&err, UntarError::Unreadable(d) if d.contains("too large")),
                "{}: {err:?}",
                kind as char
            );
        }
        // Really present, just over the limit.
        let big = vec![b'a'; 64 * 1024 + 1];
        let (_tmp, tar, out) = setup(&[entry("h", b'L', &big, "", None), file("top/a", b"x")]);
        let err = extract_folder(&tar, "top", &out, BIG, 100).unwrap_err();
        assert!(matches!(err, UntarError::Unreadable(_)), "{err:?}");
        assert!(all(&out).is_empty());
    }

    #[test]
    fn a_pax_size_or_sparse_record_is_refused() {
        for key in ["size", "GNU.sparse.map"] {
            let (_tmp, tar, out) = setup(&[
                dir("top/"),
                entry("pax", b'x', &pax(key, "5"), "", None),
                file("top/a", b"hello"),
            ]);
            let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
            // The first entry was valid, so the walk stops early, with nothing from after.
            assert!(r.stopped_early && r.files == 0, "{key}: {r:?}");
        }
    }

    #[test]
    fn folder_names_may_come_with_one_leading_dot_slash() {
        assert_eq!(
            entry_parts(b"./top/a/b", "top"),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(entry_parts(b"./top/", "top"), Some(vec![]));
        assert_eq!(entry_parts(b"top/a", "top"), Some(vec!["a".to_owned()]));
        for bad in ["././top/a", ".//top/a", "./top/./a", "./other/a", "./", "."] {
            assert_eq!(entry_parts(bad.as_bytes(), "top"), None, "{bad}");
        }
        // A folder named like an option works the same.
        assert_eq!(
            entry_parts(
                b"./--checkpoint-action=exec=x/f",
                "--checkpoint-action=exec=x"
            ),
            Some(vec!["f".to_owned()])
        );
    }

    #[test]
    fn an_archive_that_ends_early_keeps_what_was_extracted() {
        let mut bytes = [dir("top/"), file("top/a", b"first")].concat();
        bytes.extend(entry("top/b", b'0', b"abc", "", Some(1000)));
        bytes.truncate(bytes.len() - 300);
        let tmp = tempfile::tempdir().unwrap();
        let tar = tmp.path().join("a.tar");
        std::fs::write(&tar, bytes).unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert!(r.stopped_early, "{r:?}");
        assert_eq!(r.files, 1);
        // The half-written file is removed.
        assert_eq!(all(&out), ["a"]);
    }

    #[test]
    fn an_archive_cut_at_an_entry_boundary_is_flagged() {
        let bytes = [dir("top/"), file("top/a", b"first")].concat();
        let tmp = tempfile::tempdir().unwrap();
        let tar = tmp.path().join("a.tar");
        std::fs::write(&tar, bytes).unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert!(r.stopped_early, "{r:?}");
        assert_eq!(r.files, 1);
        // The complete archive is not flagged.
        let (_t, tar, out2) = setup(&[dir("top/"), file("top/a", b"first")]);
        let r = extract_folder(&tar, "top", &out2, BIG, 100).unwrap();
        assert!(!r.stopped_early, "{r:?}");
    }

    #[test]
    fn a_stream_with_no_entries_is_an_error_but_an_empty_folder_is_not() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = tmp.path().join("a.tar");
        for bytes in [vec![], vec![0u8; 1024], vec![0u8; 10240]] {
            std::fs::write(&tar, bytes).unwrap();
            let out = tmp.path().join("out");
            let _ = std::fs::create_dir(&out);
            let err = extract_folder(&tar, "top", &out, BIG, 100).unwrap_err();
            assert!(matches!(err, UntarError::Empty), "{err:?}");
        }
        let (_t, tar, out) = setup(&[dir("top/")]);
        let r = extract_folder(&tar, "top", &out, BIG, 100).unwrap();
        assert!(!r.stopped_early && r.files == 0, "{r:?}");
    }

    fn with_free<'a>(free: aemu_adb::FreeSpace<'a>, chunk: u64) -> Env<'a> {
        Env {
            free,
            chunk,
            cancel: None,
        }
    }

    #[test]
    fn a_file_needs_room_on_top_of_the_free_space_floor() {
        let (_tmp, tar, out) = setup(&[file("top/a", &[1u8; 600])]);
        let limits = TransferLimits {
            max_bytes: u64::MAX,
            min_free: 1000,
            idle: None,
        };
        let tight = |_: &Path| Ok(1500);
        let err = extract_folder_with(&tar, "top", &out, limits, 100, &with_free(&tight, 1 << 20))
            .unwrap_err();
        assert!(matches!(err, UntarError::DiskLow), "{err:?}");
        let roomy = |_: &Path| Ok(1600);
        let r = extract_folder_with(&tar, "top", &out, limits, 100, &with_free(&roomy, 1 << 20))
            .unwrap();
        assert_eq!(r.files, 1);
    }

    #[test]
    fn free_space_that_cannot_be_read_stops_the_extraction() {
        let (_tmp, tar, out) = setup(&[file("top/a", b"x")]);
        let unknown = |_: &Path| Err(std::io::Error::other("no volume"));
        let err = extract_folder_with(&tar, "top", &out, BIG, 100, &with_free(&unknown, 1 << 20))
            .unwrap_err();
        assert!(matches!(err, UntarError::FreeSpaceUnknown), "{err:?}");
    }

    #[test]
    fn the_free_space_is_checked_again_while_a_big_file_is_copied() {
        let (_tmp, tar, out) = setup(&[file("top/big", &[1u8; 3000])]);
        let limits = TransferLimits {
            max_bytes: u64::MAX,
            min_free: 0,
            idle: None,
        };
        // Plenty for the first looks, then the disk fills up.
        let calls = std::cell::Cell::new(0u32);
        let filling = |_: &Path| {
            calls.set(calls.get() + 1);
            Ok(if calls.get() <= 2 { 10_000 } else { 100 })
        };
        let err = extract_folder_with(&tar, "top", &out, limits, 100, &with_free(&filling, 1000))
            .unwrap_err();
        assert!(matches!(err, UntarError::DiskLow), "{err:?}");
        assert!(calls.get() >= 3);
    }

    #[test]
    fn an_entry_below_a_file_is_a_clash_whatever_the_error() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path();
        std::fs::write(out.join("same"), b"x").unwrap();
        std::fs::create_dir(out.join("dir")).unwrap();
        assert!(parent_blocked(out, &out.join("same/inner")));
        assert!(parent_blocked(out, &out.join("same/deep/er/file")));
        assert!(!parent_blocked(out, &out.join("dir/inner")));
        assert!(!parent_blocked(out, &out.join("dir/new/inner")));
        assert!(!parent_blocked(out, &out.join("fresh")));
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

    #[test]
    fn a_cancel_before_the_start_writes_nothing() {
        let (_tmp, tar, out) = setup(&[dir("top/"), file("top/a", b"x")]);
        let flag = AtomicBool::new(true);
        let err = extract_folder_cancellable(&tar, "top", &out, BIG, 100, &flag).unwrap_err();
        assert!(matches!(err, UntarError::Cancelled), "{err:?}");
        assert!(all(&out).is_empty(), "{:?}", all(&out));
    }

    #[test]
    fn a_cancel_stops_between_entries() {
        let (_tmp, tar, out) = setup(&[file("top/a", b"x"), file("top/b", b"y")]);
        let flag = AtomicBool::new(false);
        // The cancel arrives while the first file is being written.
        let cancelling = |_: &Path| {
            flag.store(true, Ordering::SeqCst);
            Ok(u64::MAX)
        };
        let env = Env {
            free: &cancelling,
            chunk: 1 << 20,
            cancel: Some(&flag),
        };
        let err = extract_folder_with(&tar, "top", &out, BIG, 100, &env).unwrap_err();
        assert!(matches!(err, UntarError::Cancelled), "{err:?}");
        assert!(!out.join("top/b").exists() && !out.join("b").exists());
    }

    #[test]
    fn a_cancel_stops_inside_a_big_file_at_the_next_chunk() {
        let (_tmp, tar, out) = setup(&[file("top/big", &[1u8; 3000])]);
        let flag = AtomicBool::new(false);
        let calls = std::cell::Cell::new(0u32);
        let free = |_: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                flag.store(true, Ordering::SeqCst);
            }
            Ok(u64::MAX)
        };
        let env = Env {
            free: &free,
            chunk: 1000,
            cancel: Some(&flag),
        };
        let err = extract_folder_with(&tar, "top", &out, BIG, 100, &env).unwrap_err();
        assert!(matches!(err, UntarError::Cancelled), "{err:?}");
        // The first chunks were looked at, the rest never copied.
        assert!(calls.get() <= 3, "{}", calls.get());
    }
}
