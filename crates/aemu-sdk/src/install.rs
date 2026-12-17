//! Safe zip and xz unpacking and atomic component installation.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::SdkError;
use crate::inventory::{InstalledComponent, MARKER_FILE, Marker};
use crate::repo::{ArchiveFormat, Checksum, RemotePackage};

/// Zip-bomb guard: refuse archives that unpack to more than this many bytes.
const MAX_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// The most an xz archive may unpack to when installed (a Frida server is far smaller).
pub const MAX_XZ_UNPACKED_BYTES: u64 = crate::frida::MAX_FRIDA_BINARY;
/// The xz decoder's memory limit in KiB (64 MiB: enough for any preset's dictionary).
const XZ_MEM_LIMIT_KIB: u32 = 65_536;
/// Symlink targets are short paths; anything longer is not a real link.
const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;
const S_IFMT: u32 = 0o170_000;
const S_IFLNK: u32 = 0o120_000;

fn unsafe_path(what: impl Into<String>) -> SdkError {
    SdkError::UnsafeArchivePath(what.into())
}

fn bad_segment(seg: &str) -> bool {
    if seg.is_empty() || seg.contains(['/', '\\', ':', '\0']) {
        return true;
    }
    // Windows drops trailing dots and spaces, so `.. ` or `...` can act like `..`.
    if seg.ends_with(['.', ' ']) {
        return true;
    }
    // Windows device names, with or without an extension (`aux.txt`).
    let stem = seg.split('.').next().unwrap_or(seg).trim_end();
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let upper = stem.to_ascii_uppercase();
    RESERVED.contains(&upper.as_str())
        || ((upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.len() == 4
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0')
}

/// Directory a package installs into: its `;`-separated path segments become folders.
/// The package path comes from downloaded XML, so unsafe segments are rejected.
pub fn install_dir(sdk_root: &Path, package_path: &str) -> Result<PathBuf, SdkError> {
    let mut dir = sdk_root.to_path_buf();
    for seg in package_path.split(';') {
        if bad_segment(seg) {
            return Err(unsafe_path(package_path));
        }
        dir.push(seg);
    }
    Ok(dir)
}

struct Item {
    index: usize,
    /// Path components after validation and top-folder stripping.
    parts: Vec<String>,
    is_dir: bool,
    mode: Option<u32>,
}

/// Split an archive entry name into validated components.
fn entry_parts(name: &str) -> Result<(Vec<String>, bool), SdkError> {
    let name = name.replace('\\', "/");
    let is_dir = name.ends_with('/');
    let trimmed = name.strip_suffix('/').unwrap_or(&name);
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if bad_segment(seg) {
            return Err(unsafe_path(name.as_str()));
        }
        parts.push(seg.to_string());
    }
    Ok((parts, is_dir))
}

/// A symlink target is allowed if it is relative and, resolved from the link's own
/// directory, stays inside the unpack root. All `..` must come first, so that a link
/// chain cannot climb out through another link.
fn symlink_target_ok(link_parts: &[String], target: &str) -> bool {
    if target.is_empty() || target.starts_with(['/', '\\']) || target.contains([':', '\\', '\0']) {
        return false;
    }
    let link_dir_depth = link_parts.len().saturating_sub(1);
    let mut ups = 0usize;
    let mut seen_normal = false;
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." if seen_normal => return false,
            ".." => ups += 1,
            _ => seen_normal = true,
        }
    }
    ups <= link_dir_depth
}

fn zip_err(e: zip::result::ZipError) -> SdkError {
    SdkError::Io(e.into())
}

fn invalid_data(msg: &str) -> SdkError {
    SdkError::Io(io::Error::new(io::ErrorKind::InvalidData, msg.to_string()))
}

/// Unpack `zip` into `staging`, rejecting unsafe entries and stripping a single
/// shared top-level folder (`emulator/`, `platform-tools/`, `arm64-v8a/`).
pub fn unpack_zip(zip: &Path, staging: &Path) -> Result<(), SdkError> {
    let mut archive =
        zip::ZipArchive::new(io::BufReader::new(fs::File::open(zip)?)).map_err(zip_err)?;

    // Pass 1: validate every name and the declared total before writing anything.
    let mut items = Vec::with_capacity(archive.len());
    let mut declared_total = 0u64;
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(zip_err)?;
        let (parts, is_dir) = entry_parts(&entry.name().map_err(zip_err)?)?;
        declared_total = declared_total.saturating_add(entry.size());
        items.push(Item {
            index,
            parts,
            is_dir: is_dir || entry.is_dir(),
            mode: entry.unix_mode(),
        });
    }
    if declared_total > MAX_UNCOMPRESSED_BYTES {
        return Err(invalid_data("archive unpacks to more than 16 GiB"));
    }

    let strip = match items.first().map(|i| i.parts[0].clone()) {
        Some(top) => items
            .iter()
            .all(|i| i.parts[0] == top && (i.parts.len() > 1 || i.is_dir)),
        None => false,
    };
    if strip {
        for item in &mut items {
            item.parts.remove(0);
        }
    }

    // Pass 2: extract. Symlinks are created last so no file is ever written through one.
    fs::create_dir_all(staging)?;
    let mut written = 0u64;
    let mut links: Vec<(PathBuf, String)> = Vec::new();
    for item in &items {
        if item.parts.is_empty() {
            continue; // the stripped top folder itself
        }
        let dest = item
            .parts
            .iter()
            .fold(staging.to_path_buf(), |p, s| p.join(s));
        let is_link = item.mode.is_some_and(|m| m & S_IFMT == S_IFLNK);
        if item.is_dir && !is_link {
            fs::create_dir_all(&dest)?;
            continue;
        }
        let mut entry = archive.by_index(item.index).map_err(zip_err)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if is_link {
            let mut target = String::new();
            entry
                .by_ref()
                .take(MAX_SYMLINK_TARGET_BYTES)
                .read_to_string(&mut target)?;
            if !symlink_target_ok(&item.parts, &target) {
                return Err(unsafe_path(format!("{} -> {target}", item.parts.join("/"))));
            }
            links.push((dest, target));
            continue;
        }
        let mut out = fs::File::create(&dest)?;
        let remaining = MAX_UNCOMPRESSED_BYTES - written;
        // Count what is really written: declared sizes in the zip can lie.
        let copied = io::copy(&mut entry.by_ref().take(remaining + 1), &mut out)?;
        written += copied;
        if written > MAX_UNCOMPRESSED_BYTES {
            return Err(invalid_data("archive unpacks to more than 16 GiB"));
        }
        drop(out);
        set_file_mode(&dest, item.mode)?;
    }
    for (dest, target) in links {
        create_symlink(&target, &dest)?;
    }
    Ok(())
}

/// Unpack the single-file xz archive `src` to `dest_dir/file_name` and return the bytes
/// written. `file_name` must be one plain path segment (no separators, no `..`, no Windows
/// device names). The output is created new (never overwriting or following an existing
/// file), owner-only and executable on unix (0700). Output past `max` bytes is refused with
/// [`SdkError::TooLarge`]; corrupt input is an error. On any error the output is removed.
pub fn unpack_xz(src: &Path, dest_dir: &Path, file_name: &str, max: u64) -> Result<u64, SdkError> {
    if bad_segment(file_name) {
        return Err(unsafe_path(file_name));
    }
    let input = io::BufReader::new(fs::File::open(src)?);
    fs::create_dir_all(dest_dir)?;
    let dest = dest_dir.join(file_name);
    let mut out = create_new_executable(&dest)?;
    let result = copy_xz(input, &mut out, max);
    drop(out);
    if result.is_err() {
        let _ = fs::remove_file(&dest);
    }
    result
}

fn copy_xz(input: impl Read, out: &mut fs::File, max: u64) -> Result<u64, SdkError> {
    let reader = lzma_rust2::XzReader::new_mem_limit(input, false, XZ_MEM_LIMIT_KIB);
    // One byte past the cap tells "exactly max" from "more than max".
    let written = io::copy(&mut reader.take(max.saturating_add(1)), out)?;
    if written > max {
        return Err(SdkError::TooLarge(format!(
            "xz archive unpacks to more than {max} bytes"
        )));
    }
    out.sync_all()?;
    Ok(written)
}

#[cfg(unix)]
fn create_new_executable(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(path)?;
    // The umask may have cleared bits of 0700; set it exactly.
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o700))?;
    Ok(file)
}

#[cfg(not(unix))]
fn create_new_executable(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn set_file_mode(path: &Path, mode: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Only the rwx bits: never setuid, setgid or sticky.
    let bits = mode.map_or(0o644, |m| (m & 0o777) | 0o600);
    fs::set_permissions(path, fs::Permissions::from_mode(bits))
}

#[cfg(not(unix))]
fn set_file_mode(_path: &Path, _mode: Option<u32>) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn create_symlink(target: &str, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(not(unix))]
fn create_symlink(target: &str, link: &Path) -> io::Result<()> {
    tracing::warn!(link = %link.display(), target, "skipping symlink entry on this platform");
    Ok(())
}

/// Days since 1970-01-01 to a civil (year, month, day) date.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn rfc3339_utc(secs: u64) -> String {
    let (y, mo, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn write_marker(dir: &Path, pkg: &RemotePackage, checksum: &Checksum) -> Result<(), SdkError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (sha1, sha256) = match checksum {
        Checksum::Sha1(h) => (h.clone(), String::new()),
        Checksum::Sha256(h) => (String::new(), h.clone()),
    };
    let marker = Marker {
        path: pkg.path.clone(),
        revision: pkg.revision.to_string(),
        sha1,
        sha256,
        installed_at: rfc3339_utc(now),
    };
    let text = toml::to_string(&marker).map_err(|e| invalid_data(&e.to_string()))?;
    fs::write(dir.join(MARKER_FILE), text)?;
    Ok(())
}

fn previous_dir(target: &Path) -> PathBuf {
    let mut name: OsString = target.file_name().unwrap_or_default().to_os_string();
    name.push(".previous");
    target.with_file_name(name)
}

/// An interrupted install can leave only `<target>.previous` behind: put it back.
fn recover_previous(target: &Path) -> Result<(), SdkError> {
    let previous = previous_dir(target);
    if previous.exists() && !target.exists() {
        tracing::warn!(dir = %previous.display(), "restoring version left by an interrupted install");
        fs::rename(&previous, target)?;
    }
    Ok(())
}

/// Move `staging` into place at `target`, keeping any old version until the move worked.
fn swap_into_place(staging: &Path, target: &Path) -> Result<(), SdkError> {
    swap_with(staging, target, |from, to| fs::rename(from, to))
}

fn swap_with(
    staging: &Path,
    target: &Path,
    rename: impl Fn(&Path, &Path) -> io::Result<()>,
) -> Result<(), SdkError> {
    let previous = previous_dir(target);
    if previous.exists() && target.exists() {
        fs::remove_dir_all(&previous)?; // stale: the target is intact
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let had_old = target.exists();
    if had_old {
        rename(target, &previous)?;
    }
    if let Err(e) = rename(staging, target) {
        if had_old && let Err(restore) = rename(&previous, target) {
            tracing::error!(error = %restore, "could not restore the previous version");
            return Err(SdkError::Io(io::Error::new(
                e.kind(),
                format!(
                    "install failed ({e}) and the previous version could not be restored ({restore}); it remains in {}",
                    previous.display()
                ),
            )));
        }
        return Err(e.into());
    }
    if had_old && let Err(e) = fs::remove_dir_all(&previous) {
        tracing::warn!(error = %e, "could not remove the previous version");
    }
    Ok(())
}

/// Install `pkg` from the downloaded archive `src` (whose `checksum` is already verified)
/// into `sdk_root`, unpacking it as `format` says. A Frida package (`frida;…`) must also
/// unpack to an ELF binary for its ABI ([`crate::check_elf`]), checked before the swap.
/// The old version, if any, stays usable until the new one is fully in place.
pub fn install_atomically(
    src: &Path,
    sdk_root: &Path,
    pkg: &RemotePackage,
    checksum: &Checksum,
    format: &ArchiveFormat,
) -> Result<InstalledComponent, SdkError> {
    let target = install_dir(sdk_root, &pkg.path)?;
    recover_previous(&target)?;
    let staging_root = sdk_root.join(".staging");
    fs::create_dir_all(&staging_root)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let staging = staging_root.join(format!("{}-{nanos}", std::process::id()));

    let unpacked = match format {
        ArchiveFormat::Zip => unpack_zip(src, &staging),
        ArchiveFormat::Xz { file_name } => {
            unpack_xz(src, &staging, file_name, MAX_XZ_UNPACKED_BYTES).map(|_| ())
        }
    };
    // Checked in staging: a refused binary never reaches the target (staging is removed below).
    let result = unpacked
        .and_then(|()| crate::frida::check_unpacked(&pkg.path, format, &staging))
        .and_then(|()| write_marker(&staging, pkg, checksum))
        .and_then(|()| swap_into_place(&staging, &target));

    if staging.exists()
        && let Err(e) = fs::remove_dir_all(&staging)
    {
        tracing::warn!(dir = %staging.display(), error = %e, "could not remove staging directory");
    }
    let _ = fs::remove_dir(&staging_root); // only succeeds when empty
    result?;
    Ok(InstalledComponent {
        path: pkg.path.clone(),
        revision: pkg.revision,
        dir: target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_and_dotted_segments_are_bad() {
        for bad in [
            ".", "..", "...", ".. ", "a.", "a ", "CON", "con", "Aux.txt", "nul", "COM1", "lpt9.x",
            "prn ",
        ] {
            assert!(bad_segment(bad), "{bad:?}");
        }
        for ok in [
            "emulator", "lib.so", "COM0", "CONSOLE", "COM10", "a b", "x86_64", ".hidden",
        ] {
            assert!(!bad_segment(ok), "{ok:?}");
        }
    }

    fn dirs() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("emulator");
        let staging = d.path().join("stage");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("old"), b"1").unwrap();
        fs::create_dir_all(&staging).unwrap();
        (d, target, staging)
    }

    #[test]
    fn failed_swap_restores_previous() {
        let (_d, target, staging) = dirs();
        // Only the staging -> target rename fails.
        let r = swap_with(&staging, &target, |from, to| {
            if from == staging {
                Err(io::Error::other("boom"))
            } else {
                fs::rename(from, to)
            }
        });
        assert!(r.is_err());
        assert!(target.join("old").exists());
        assert!(!previous_dir(&target).exists());
    }

    #[test]
    fn failed_restore_is_reported() {
        let (_d, target, staging) = dirs();
        let r = swap_with(&staging, &target, |from, to| {
            if from == staging || to == target {
                Err(io::Error::other("boom"))
            } else {
                fs::rename(from, to)
            }
        });
        let msg = r.unwrap_err().to_string();
        assert!(msg.contains("could not be restored"), "{msg}");
        assert!(previous_dir(&target).join("old").exists());
    }

    #[test]
    fn rfc3339_known_dates() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_709_210_096), "2024-02-29T12:34:56Z");
    }
}
