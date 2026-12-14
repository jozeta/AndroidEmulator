//! Safe zip unpacking and atomic component installation.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::SdkError;
use crate::inventory::{InstalledComponent, MARKER_FILE, Marker};
use crate::repo::RemotePackage;

/// Zip-bomb guard: refuse archives that unpack to more than this many bytes.
const MAX_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Symlink targets are short paths; anything longer is not a real link.
const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;
const S_IFMT: u32 = 0o170_000;
const S_IFLNK: u32 = 0o120_000;

fn unsafe_path(what: impl Into<String>) -> SdkError {
    SdkError::UnsafeArchivePath(what.into())
}

fn bad_segment(seg: &str) -> bool {
    seg.is_empty() || seg == "." || seg == ".." || seg.contains(['/', '\\', ':', '\0'])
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

fn write_marker(dir: &Path, pkg: &RemotePackage, sha1: &str) -> Result<(), SdkError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let marker = Marker {
        path: pkg.path.clone(),
        revision: pkg.revision.to_string(),
        sha1: sha1.to_string(),
        installed_at: rfc3339_utc(now),
    };
    let text = toml::to_string(&marker).map_err(|e| invalid_data(&e.to_string()))?;
    fs::write(dir.join(MARKER_FILE), text)?;
    Ok(())
}

/// Move `staging` into place at `target`, keeping any old version until the move worked.
fn swap_into_place(staging: &Path, target: &Path) -> Result<(), SdkError> {
    let mut previous_name: OsString = target.file_name().unwrap_or_default().to_os_string();
    previous_name.push(".previous");
    let previous = target.with_file_name(previous_name);

    if previous.exists() {
        fs::remove_dir_all(&previous)?; // leftover from an interrupted install
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let had_old = target.exists();
    if had_old {
        fs::rename(target, &previous)?;
    }
    if let Err(e) = fs::rename(staging, target) {
        if had_old && let Err(restore) = fs::rename(&previous, target) {
            tracing::error!(error = %restore, "could not restore the previous version");
        }
        return Err(e.into());
    }
    if had_old && let Err(e) = fs::remove_dir_all(&previous) {
        tracing::warn!(error = %e, "could not remove the previous version");
    }
    Ok(())
}

/// Install `pkg` from `zip` (whose SHA-1 is `sha1`, already verified) into `sdk_root`.
/// The old version, if any, stays usable until the new one is fully in place.
pub fn install_atomically(
    zip: &Path,
    sdk_root: &Path,
    pkg: &RemotePackage,
    sha1: &str,
) -> Result<InstalledComponent, SdkError> {
    let target = install_dir(sdk_root, &pkg.path)?;
    let staging_root = sdk_root.join(".staging");
    fs::create_dir_all(&staging_root)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let staging = staging_root.join(format!("{}-{nanos}", std::process::id()));

    let result = unpack_zip(zip, &staging)
        .and_then(|()| write_marker(&staging, pkg, sha1))
        .and_then(|()| swap_into_place(&staging, &target));

    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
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
    fn rfc3339_known_dates() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_709_210_096), "2024-02-29T12:34:56Z");
    }
}
