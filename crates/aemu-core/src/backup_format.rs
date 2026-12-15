//! Our own reader of the Android backup format that `bu backup` (what
//! `adb backup` runs on the device) writes: a short text header, then a tar,
//! zlib-compressed or not. The stream comes from a possibly hostile device,
//! so the header is read line by line with a length limit, anything but an
//! unencrypted version 1 to 5 is refused, and inflation stops at a cap (a
//! zlib bomb ends there). The tar itself is unpacked by `tools::untar`.

use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// The first line of every backup.
const MAGIC: &[u8] = b"ANDROID BACKUP";
/// Longest header line read (without its newline).
const MAX_HEADER_LINE: usize = 32;

/// What the header says about the data after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupHeader {
    /// The format version (1 to 5).
    pub version: u8,
    /// Whether the tar is zlib-compressed.
    pub compressed: bool,
}

/// Why a backup stream isn't read.
#[derive(Debug)]
pub enum BackupError {
    /// The stream doesn't start like a backup (the device's error text, or
    /// nothing at all).
    NotABackup,
    /// The backup is encrypted (a password was set on the device).
    Encrypted,
    /// A version this reader doesn't know.
    UnsupportedVersion(u8),
    /// The inflated data is over the cap.
    TooLarge,
    /// The stream ends inside the header, or its data can't be inflated at
    /// all.
    Truncated,
    /// The computer's free space fell below the minimum (or couldn't be read).
    DiskLow,
    /// The inflation was cancelled.
    Cancelled,
    /// A local file operation failed.
    Io(std::io::Error),
}

impl From<std::io::Error> for BackupError {
    fn from(e: std::io::Error) -> Self {
        BackupError::Io(e)
    }
}

/// Reads the four header lines from `r` (one byte at a time, so `r` stops
/// right after the header): `ANDROID BACKUP`, the version, `0` or `1` for
/// compression and the encryption, which must be `none`.
pub fn read_header(r: &mut impl Read) -> Result<BackupHeader, BackupError> {
    // Anything other than the magic line (the device's error text, an empty
    // stream) is not a backup; after it, a missing line is a cut header.
    match read_line(r)? {
        Line::Text(t) if t == MAGIC => {}
        _ => return Err(BackupError::NotABackup),
    }
    let version = match read_line(r)? {
        Line::End => return Err(BackupError::Truncated),
        Line::TooLong => return Err(BackupError::NotABackup),
        Line::Text(t) => parse_version(&t)?,
    };
    let compressed = match read_line(r)? {
        Line::End => return Err(BackupError::Truncated),
        Line::Text(t) if t == b"0" => false,
        Line::Text(t) if t == b"1" => true,
        _ => return Err(BackupError::NotABackup),
    };
    match read_line(r)? {
        Line::End => Err(BackupError::Truncated),
        Line::Text(t) if t == b"none" => Ok(BackupHeader {
            version,
            compressed,
        }),
        // `AES-256` or anything else: never guessed at.
        _ => Err(BackupError::Encrypted),
    }
}

/// One header line.
enum Line {
    /// The line without its newline.
    Text(Vec<u8>),
    /// The stream ended before a newline.
    End,
    /// More than [`MAX_HEADER_LINE`] bytes without a newline.
    TooLong,
}

/// Reads one line, a byte at a time (nothing past the newline is read).
fn read_line(r: &mut impl Read) -> Result<Line, BackupError> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) => return Ok(Line::End),
            Ok(_) if byte[0] == b'\n' => return Ok(Line::Text(line)),
            Ok(_) if line.len() == MAX_HEADER_LINE => return Ok(Line::TooLong),
            Ok(_) => line.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(BackupError::Io(e)),
        }
    }
}

/// A decimal version from 1 to 5; other numbers are unsupported (255 stands
/// for any too large to say), anything else is not a backup.
fn parse_version(text: &[u8]) -> Result<u8, BackupError> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return Err(BackupError::NotABackup);
    }
    let n = std::str::from_utf8(text)
        .ok()
        .and_then(|t| t.parse::<u8>().ok())
        .unwrap_or(u8::MAX);
    if (1..=5).contains(&n) {
        Ok(n)
    } else {
        Err(BackupError::UnsupportedVersion(n))
    }
}

/// Writes the data after the header of the backup at `src` (`header_len`
/// bytes long) to the new file `dest` (created owner-only; it must not
/// exist): inflated when `compressed`, copied as is otherwise. More than
/// `cap` bytes give `TooLarge`; `cancel` stops it. On any error `dest` is
/// removed. Returns the bytes written.
pub fn inflate_to_tar(
    src: &Path,
    header_len: u64,
    compressed: bool,
    dest: &Path,
    cap: u64,
    cancel: &AtomicBool,
) -> Result<u64, BackupError> {
    let room = Room {
        free: &aemu_platform::free_space,
        min_free: aemu_adb::TransferLimits::DEFAULT.min_free,
        every: CHECK_EVERY,
    };
    inflate_with(src, header_len, compressed, dest, cap, cancel, &room)
}

/// Bytes written between two looks at the free space.
const CHECK_EVERY: u64 = 64 * 1024 * 1024;

/// The free-space rule of an inflation (replaced in tests).
pub(crate) struct Room<'a> {
    /// Reads the free space of the volume holding a path.
    pub free: aemu_adb::FreeSpace<'a>,
    /// Inflation stops when less than this would be left.
    pub min_free: u64,
    /// Bytes written between two looks at the free space.
    pub every: u64,
}

pub(crate) fn inflate_with(
    src: &Path,
    header_len: u64,
    compressed: bool,
    dest: &Path,
    cap: u64,
    cancel: &AtomicBool,
    room: &Room<'_>,
) -> Result<u64, BackupError> {
    // Only a file this call created is ever removed.
    let out = crate::tools::untar::create_private_file(dest)?;
    let r = copy_data(src, header_len, compressed, out, dest, cap, cancel, room);
    if r.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    r
}

/// The data after the header, inflated or not, into `out` (the file at
/// `dest`).
#[allow(clippy::too_many_arguments)]
fn copy_data(
    src: &Path,
    header_len: u64,
    compressed: bool,
    mut out: std::fs::File,
    dest: &Path,
    cap: u64,
    cancel: &AtomicBool,
    room: &Room<'_>,
) -> Result<u64, BackupError> {
    use std::io::{BufReader, Seek, SeekFrom, Write};
    let mut file = std::fs::File::open(src)?;
    file.seek(SeekFrom::Start(header_len))?;
    let reader: Box<dyn Read> = if compressed {
        Box::new(flate2::read::ZlibDecoder::new(BufReader::new(file)))
    } else {
        Box::new(file)
    };
    // One byte past the cap is enough to know it is over.
    let mut reader = reader.take(cap.saturating_add(1));
    let dir = dest.parent().unwrap_or(dest);
    let mut buf = vec![0u8; 64 * 1024];
    let (mut total, mut checked_at) = (0u64, None::<u64>);
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(BackupError::Cancelled);
        }
        if checked_at.is_none_or(|at| total - at >= room.every) {
            match (room.free)(dir) {
                Ok(free) if free >= room.min_free.saturating_add(room.every) => {}
                _ => return Err(BackupError::DiskLow),
            }
            checked_at = Some(total);
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // A zlib stream that is cut or damaged: what was inflated before
            // is kept (the extractor sees where the tar ends early); with
            // nothing at all there is no backup to read.
            Err(_) if compressed && total > 0 => break,
            Err(_) if compressed => return Err(BackupError::Truncated),
            Err(e) => return Err(BackupError::Io(e)),
        };
        total += n as u64;
        if total > cap {
            return Err(BackupError::TooLarge);
        }
        out.write_all(&buf[..n])?;
    }
    out.flush()?;
    if compressed && total == 0 {
        return Err(BackupError::Truncated);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_testkit::fixtures::{backup_fixture, backup_fixture_tar, backup_of};
    use std::io::{Seek, Write};

    fn header(bytes: &[u8]) -> Result<BackupHeader, BackupError> {
        read_header(&mut std::io::Cursor::new(bytes))
    }

    #[test]
    fn header_parses_version_and_compression() {
        let h = header(b"ANDROID BACKUP\n5\n1\nnone\nrest").unwrap();
        assert_eq!(
            h,
            BackupHeader {
                version: 5,
                compressed: true
            }
        );
        let h = header(b"ANDROID BACKUP\n1\n0\nnone\n").unwrap();
        assert_eq!(
            h,
            BackupHeader {
                version: 1,
                compressed: false
            }
        );
        // The reader stops right after the header.
        let mut c = std::io::Cursor::new(b"ANDROID BACKUP\n3\n1\nnone\nTAR".to_vec());
        read_header(&mut c).unwrap();
        assert_eq!(c.stream_position().unwrap(), 24);
    }

    #[test]
    fn encrypted_header_is_refused() {
        let e = header(b"ANDROID BACKUP\n5\n1\nAES-256\nsalt\n").unwrap_err();
        assert!(matches!(e, BackupError::Encrypted), "{e:?}");
    }

    #[test]
    fn not_a_backup_is_refused() {
        for bytes in [
            &b""[..],
            b"Unable to open service 'bu'",
            b"Unable to open service 'bu'\n",
            b"android backup\n5\n1\nnone\n",
            b"ANDROID BACKUPS\n5\n1\nnone\n",
            b"ANDROID BACKUP\nfive\n1\nnone\n",
            b"ANDROID BACKUP\n5\n2\nnone\n",
            // A line longer than 32 bytes is never read whole.
            b"ANDROID BACKUP\n5\n100000000000000000000000000000000000\nnone\n",
        ] {
            let e = header(bytes).unwrap_err();
            assert!(
                matches!(e, BackupError::NotABackup),
                "{:?}: {e:?}",
                String::from_utf8_lossy(bytes)
            );
        }
        // A header cut short.
        let e = header(b"ANDROID BACKUP\n5\n1\n").unwrap_err();
        assert!(matches!(e, BackupError::Truncated), "{e:?}");
    }

    #[test]
    fn unsupported_version_is_refused() {
        for (text, v) in [("99", 99u8), ("0", 0), ("6", 6), ("1000", 255)] {
            let e = header(format!("ANDROID BACKUP\n{text}\n1\nnone\n").as_bytes()).unwrap_err();
            assert!(
                matches!(e, BackupError::UnsupportedVersion(n) if n == v),
                "{text}: {e:?}"
            );
        }
    }

    /// The backup's bytes in a file, with the header's length.
    fn backup_file(dir: &Path, bytes: &[u8]) -> (std::path::PathBuf, u64, bool) {
        let p = dir.join("backup.ab");
        std::fs::write(&p, bytes).unwrap();
        let mut f = std::fs::File::open(&p).unwrap();
        let h = read_header(&mut f).unwrap();
        (p, f.stream_position().unwrap(), h.compressed)
    }

    fn never() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn compressed_and_plain_backups_inflate_to_the_same_tar() {
        let tmp = tempfile::tempdir().unwrap();
        for compressed in [true, false] {
            let (src, len, z) = backup_file(tmp.path(), &backup_fixture(compressed));
            assert_eq!(z, compressed);
            let dest = tmp.path().join(format!("out-{compressed}.tar"));
            let n = inflate_to_tar(&src, len, z, &dest, 1 << 20, &never()).unwrap();
            let tar = backup_fixture_tar();
            assert_eq!(n, tar.len() as u64);
            assert_eq!(std::fs::read(&dest).unwrap(), tar);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
    }

    #[test]
    fn bomb_stops_at_the_cap() {
        let tmp = tempfile::tempdir().unwrap();
        // 16 MiB of zeros compress to a few KiB.
        let bomb = backup_of(&vec![0u8; 16 << 20], true);
        assert!(bomb.len() < 64 * 1024, "{}", bomb.len());
        let (src, len, z) = backup_file(tmp.path(), &bomb);
        let dest = tmp.path().join("out.tar");
        let e = inflate_to_tar(&src, len, z, &dest, 1 << 20, &never()).unwrap_err();
        assert!(matches!(e, BackupError::TooLarge), "{e:?}");
        assert!(!dest.exists(), "the partial file is removed");
        // Exactly the cap is fine.
        let exact = backup_of(&vec![0u8; 1 << 20], true);
        let (src, len, z) = backup_file(tmp.path(), &exact);
        let n = inflate_to_tar(&src, len, z, &dest, 1 << 20, &never()).unwrap();
        assert_eq!(n, 1 << 20);
    }

    #[test]
    fn a_cut_stream_keeps_what_was_inflated() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = vec![7u8; 256 * 1024];
        let mut full = backup_of(&tar, true);
        full.truncate(full.len() - 100);
        let (src, len, z) = backup_file(tmp.path(), &full);
        let dest = tmp.path().join("out.tar");
        let n = inflate_to_tar(&src, len, z, &dest, 1 << 20, &never()).unwrap();
        assert!(n > 0 && n < tar.len() as u64, "{n}");
        assert_eq!(std::fs::read(&dest).unwrap(), tar[..n as usize]);
        // Garbage after the header inflates to nothing: that is truncated.
        let mut junk = b"ANDROID BACKUP\n5\n1\nnone\n".to_vec();
        junk.extend_from_slice(b"this is not zlib");
        let (src, len, z) = backup_file(tmp.path(), &junk);
        let dest = tmp.path().join("junk.tar");
        let e = inflate_to_tar(&src, len, z, &dest, 1 << 20, &never()).unwrap_err();
        assert!(matches!(e, BackupError::Truncated), "{e:?}");
        assert!(!dest.exists());
    }

    #[test]
    fn inflation_stops_when_cancelled_or_short_of_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, len, z) = backup_file(tmp.path(), &backup_fixture(true));
        let dest = tmp.path().join("out.tar");
        let e = inflate_to_tar(&src, len, z, &dest, 1 << 20, &AtomicBool::new(true)).unwrap_err();
        assert!(matches!(e, BackupError::Cancelled), "{e:?}");
        assert!(!dest.exists());
        let low = Room {
            free: &|_| Ok(10),
            min_free: 1 << 30,
            every: 1 << 20,
        };
        let e = inflate_with(&src, len, z, &dest, 1 << 20, &never(), &low).unwrap_err();
        assert!(matches!(e, BackupError::DiskLow), "{e:?}");
        assert!(!dest.exists());
        let unknown = Room {
            free: &|_| Err(std::io::Error::other("no")),
            ..low
        };
        let e = inflate_with(&src, len, z, &dest, 1 << 20, &never(), &unknown).unwrap_err();
        assert!(matches!(e, BackupError::DiskLow), "{e:?}");
    }

    #[test]
    fn an_existing_destination_is_never_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, len, z) = backup_file(tmp.path(), &backup_fixture(false));
        let dest = tmp.path().join("taken.tar");
        let mut f = std::fs::File::create(&dest).unwrap();
        f.write_all(b"mine").unwrap();
        let e = inflate_to_tar(&src, len, z, &dest, 1 << 20, &never()).unwrap_err();
        assert!(matches!(e, BackupError::Io(_)), "{e:?}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"mine");
    }
}
