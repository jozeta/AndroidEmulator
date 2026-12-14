//! Per-launch emulator log files: `<logs>/emulator-<avd id>-<nanos>.log`.
//!
//! The emulator writes stdout and stderr straight into the file (no pipes),
//! so it keeps running when this app quits without stopping it.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Log files kept per device (the newest ones).
pub const KEEP_PER_DEVICE: usize = 10;
/// How much of the end of the log `tail` reads.
const TAIL_BYTES: u64 = 64 * 1024;
/// Lines returned by `tail`.
const TAIL_LINES: usize = 50;

/// The AVD id of a log file name made by `create`, if it is one.
fn avd_of(name: &str) -> Option<&str> {
    let stem = name.strip_prefix("emulator-")?.strip_suffix(".log")?;
    let (id, nanos) = stem.rsplit_once('-')?;
    (!id.is_empty() && !nanos.is_empty() && nanos.bytes().all(|b| b.is_ascii_digit())).then_some(id)
}

/// Creates a new log file for `avd_id` in `dir` (owner-only on unix, never
/// reusing an existing file) and removes all but the newest
/// [`KEEP_PER_DEVICE`] logs of that device.
pub fn create(dir: &Path, avd_id: &str) -> io::Result<(PathBuf, File)> {
    std::fs::create_dir_all(dir)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut n = nanos;
    let (path, file) = loop {
        // Zero-padded, so names sort by time.
        let path = dir.join(format!("emulator-{avd_id}-{n:024}.log"));
        match opts.open(&path) {
            Ok(f) => break (path, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e),
        }
    };
    prune(dir, avd_id);
    Ok((path, file))
}

fn prune(dir: &Path, avd_id: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| avd_of(n) == Some(avd_id))
        .collect();
    names.sort();
    let excess = names.len().saturating_sub(KEEP_PER_DEVICE);
    for old in &names[..excess] {
        if let Err(e) = std::fs::remove_file(dir.join(old)) {
            tracing::warn!("could not remove old emulator log {old}: {e}");
        }
    }
}

/// The last lines of a log (at most 50, from its last 64 KiB). Output is
/// untrusted: decoded lossily, only ever shown as text.
pub fn tail(path: &Path) -> String {
    let read = || -> io::Result<Vec<u8>> {
        let mut f = File::open(path)?;
        let len = f.metadata()?.len();
        f.seek(SeekFrom::Start(len.saturating_sub(TAIL_BYTES)))?;
        let mut buf = Vec::new();
        f.take(TAIL_BYTES).read_to_end(&mut buf)?;
        Ok(buf)
    };
    let Ok(buf) = read() else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    lines[lines.len().saturating_sub(TAIL_LINES)..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn names_parse_back_to_their_avd() {
        assert_eq!(avd_of("emulator-A-000123.log"), Some("A"));
        assert_eq!(avd_of("emulator-A-B-000123.log"), Some("A-B"));
        assert_eq!(avd_of("emulator-A-12x.log"), None);
        assert_eq!(avd_of("other.log"), None);
    }

    #[test]
    fn create_keeps_the_newest_ten_per_device() {
        let dir = tempfile::tempdir().unwrap();
        let mut made = vec![];
        for _ in 0..12 {
            made.push(create(dir.path(), "A").unwrap().0);
        }
        let other = create(dir.path(), "A-B").unwrap().0;
        assert!(!made[0].exists() && !made[1].exists());
        assert!(made[2..].iter().all(|p| p.exists()));
        assert!(other.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&made[11]).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn tail_returns_the_last_lines() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut f) = create(dir.path(), "A").unwrap();
        for i in 0..200 {
            writeln!(f, "line {i}").unwrap();
        }
        // A large last chunk: only the final 64 KiB are read.
        f.write_all(&vec![b'x'; 100_000]).unwrap();
        writeln!(f, "\nlast").unwrap();
        let t = tail(&path);
        assert!(t.ends_with("last"), "{t}");
        assert!(!t.contains("line 0"));
        assert!(t.len() <= 64 * 1024);
        assert_eq!(tail(&dir.path().join("missing")), "");
    }
}
