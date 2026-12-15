//! Backup extraction: the app's data as the device's own backup gives it
//! (what `adb backup` sees, the subject of the MASTG backup tests). The
//! device command is `bu backup -noapk <package>` through `exec-out` (no
//! `adb backup` client, which would write wherever it is told, and never a
//! restore). The device asks the user to confirm on its screen; the stream
//! then goes into a private temporary folder (at most 2 GiB, given up after
//! 30 s without data once it flows, 10 minutes in all), through our own
//! header reader and capped inflation (`backup_format`) and the validating
//! extractor (`untar`), into a new private folder of the exports folder.
//! Every temporary file goes on success, failure and Stop.

use super::files::{
    PULL_TEMP, RemoveOnDrop, create_private_dir, ensure_exports, new_private_dir, publish,
    save_error,
};
use super::untar::{self, Extracted, UntarError};
use super::{ToolUpdate, cancel_signal, emit, target};
use crate::backup_format::{self, BackupError};
use crate::media::{safe_file_name, timestamp};
use crate::state::{SharedCore, uerr};
use aemu_adb::{AdbError, TransferLimits, valid_package_name};
use aemu_sdk::UserError;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// The most a backup may take, both as sent and once inflated.
pub const BACKUP_CAP: u64 = 2 * 1024 * 1024 * 1024;
/// A backup stream that sends nothing for this long (once it has started)
/// is given up.
const BACKUP_IDLE: Duration = Duration::from_secs(30);
/// The start of a backup's action key (`backup:<package>`).
pub const BACKUP_KEY_PREFIX: &str = "backup:";
/// Said when the backup holds nothing but the app's manifest (Android 12 and
/// later leave out the data of most apps that aren't debuggable).
pub const NOT_INCLUDED: &str = "This app's data is not included in backups on this Android version";

/// The action key of the backup of `package` (see `ToolCommand::action_key`).
pub fn backup_key(package: &str) -> String {
    format!("{BACKUP_KEY_PREFIX}{package}")
}

pub(super) fn is_backup_key(key: &str) -> bool {
    key.starts_with(BACKUP_KEY_PREFIX)
}

pub(super) fn already_running() -> UserError {
    uerr(
        "A backup is already running",
        "Wait for it to end, or stop it in its app's details.",
        "",
    )
}

fn failed(package: &str, next: impl Into<String>, details: impl Into<String>) -> UserError {
    uerr(format!("Couldn't back up {package}"), next, details)
}

/// `BackupApp`: see the module docs. A stopped backup answers nothing (the
/// stop says so).
pub(crate) async fn backup_app(
    core: &SharedCore,
    id: &str,
    package: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    if !valid_package_name(package) {
        return Err(uerr(
            "That isn't a package name",
            "Pick the app in the Apps tab.",
            "",
        ));
    }
    let t = target(core, id).await?;
    let exports = ensure_exports(core)?;
    let work = new_private_dir(&exports, PULL_TEMP).map_err(|e| save_error(&e))?;
    let cleanup = RemoveOnDrop::new(&work);
    let stream = work.join("backup.ab");
    let cancel = cancel_signal();
    // Stopped before it got going: the stop already said so.
    if cancel.is_cancelled() {
        return Ok(vec![]);
    }
    emit(
        core,
        id,
        ToolUpdate::BackupWaiting {
            package: package.to_owned(),
        },
    );
    let limits = TransferLimits {
        max_bytes: BACKUP_CAP,
        min_free: TransferLimits::DEFAULT.min_free,
        idle: Some(BACKUP_IDLE),
    };
    let args = ["bu", "backup", "-noapk", package];
    let download =
        t.adb
            .exec_out_to_file_after_confirm(&t.serial, &args, &stream, limits, &t.progress);
    let sent = tokio::select! {
        r = download => r.map_err(|e| download_error(package, &e))?,
        // The cleanup guard removes the temporary folder as this returns.
        () = cancel.cancelled() => return Ok(vec![]),
    };
    if sent == 0 {
        return Err(uerr(
            format!("No backup came from {package}"),
            "The backup was declined on the device screen, or the device refused it. Try again and tap \u{201c}Back up my data\u{201d}.",
            "",
        ));
    }
    let (pkg, dir, signal) = (package.to_owned(), work.clone(), cancel.clone());
    // The cleanup guard goes with the blocking thread: the folder is removed
    // only after the thread stopped writing, even if this task is dropped.
    let (unpacked, cleanup) = tokio::task::spawn_blocking(move || {
        let r = unpack(&stream, &dir, &pkg, signal.flag());
        (r, cleanup)
    })
    .await
    .map_err(|e| save_error(&std::io::Error::other(e)))?;
    let unpacked = match unpacked {
        Err(Unpack::Cancelled) => return Ok(vec![]),
        r => r.map_err(|e| unpack_error(package, e))?,
    };
    if cancel.is_cancelled() {
        return Ok(vec![]);
    }
    let name = safe_file_name(&format!("backup-{package}-{}", timestamp()));
    let path = publish(&unpacked.item, &exports, &name).map_err(|e| save_error(&e))?;
    drop(cleanup);
    // Stopped while it was being published: the stop said so, and the user
    // doesn't want the folder.
    if cancel.is_cancelled() {
        remove_published(&path);
        return Ok(vec![]);
    }
    let mut out = vec![ToolUpdate::Saved {
        what: saved_what(&unpacked.extracted),
        path,
    }];
    if unpacked.only_manifest {
        out.push(ToolUpdate::Done(NOT_INCLUDED.into()));
    }
    Ok(out)
}

/// Removes a published backup folder that a stop came too late for.
pub(super) fn remove_published(path: &Path) {
    if let Err(e) = std::fs::remove_dir_all(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(error = %e, "could not remove a stopped backup");
    }
}

/// What the `Saved` notice calls the backup: its counts, and whether the
/// stream ended early.
fn saved_what(e: &Extracted) -> String {
    let files = match e.files {
        1 => "1 file".to_owned(),
        n => format!("{n} files"),
    };
    let skipped = e.links_skipped + e.names_skipped;
    let counts = if skipped > 0 {
        format!("{files}, {skipped} skipped")
    } else {
        files
    };
    if e.stopped_early {
        format!("Backup ({counts}; the stream ended early)")
    } else {
        format!("Backup ({counts})")
    }
}

/// A backup unpacked into its temporary folder.
#[derive(Debug)]
struct Unpacked {
    /// The folder to publish (`<work>/item`, holding `<package>/...`).
    item: PathBuf,
    extracted: Extracted,
    /// Nothing but `<package>/_manifest` was in it.
    only_manifest: bool,
}

/// Why unpacking stopped.
#[derive(Debug)]
enum Unpack {
    /// Not a backup; the stream's first line (plain text) is the detail.
    NotABackup(String),
    Format(BackupError),
    Untar(UntarError),
    Io(std::io::Error),
    Cancelled,
}

impl From<std::io::Error> for Unpack {
    fn from(e: std::io::Error) -> Self {
        Unpack::Io(e)
    }
}

/// Reads the header of the stream at `stream`, inflates its tar next to it
/// and extracts the `apps` folder into `<work>/item`. The stream and the tar
/// are deleted as soon as they are used up.
fn unpack(
    stream: &Path,
    work: &Path,
    package: &str,
    cancel: &AtomicBool,
) -> Result<Unpacked, Unpack> {
    use std::io::Seek;
    let mut f = std::fs::File::open(stream)?;
    let header = match backup_format::read_header(&mut f) {
        Ok(h) => h,
        Err(BackupError::NotABackup) => {
            let line = aemu_adb::sanitize_line(&aemu_adb::first_line(stream), false);
            return Err(Unpack::NotABackup(line));
        }
        Err(e) => return Err(Unpack::Format(e)),
    };
    let header_len = f.stream_position()?;
    drop(f);
    let tar = work.join("backup.tar");
    let inflated = backup_format::inflate_to_tar(
        stream,
        header_len,
        header.compressed,
        &tar,
        BACKUP_CAP,
        cancel,
    );
    let _ = std::fs::remove_file(stream);
    match inflated {
        Ok(_) => {}
        Err(BackupError::Cancelled) => return Err(Unpack::Cancelled),
        Err(e) => return Err(Unpack::Format(e)),
    }
    let item = work.join("item");
    create_private_dir(&item)?;
    let limits = TransferLimits {
        max_bytes: BACKUP_CAP,
        min_free: TransferLimits::DEFAULT.min_free,
        idle: None,
    };
    let extracted =
        untar::extract_folder_cancellable(&tar, "apps", &item, limits, untar::MAX_ENTRIES, cancel);
    let _ = std::fs::remove_file(&tar);
    let extracted = match extracted {
        Ok(e) => e,
        Err(UntarError::Cancelled) => return Err(Unpack::Cancelled),
        Err(e) => return Err(Unpack::Untar(e)),
    };
    // The extractor makes only folders and regular files.
    let manifest = item.join(package).join("_manifest");
    let only_manifest =
        extracted.files == 1 && std::fs::symlink_metadata(&manifest).is_ok_and(|m| m.is_file());
    Ok(Unpacked {
        item,
        extracted,
        only_manifest,
    })
}

fn download_error(package: &str, e: &AdbError) -> UserError {
    let next = match e {
        AdbError::TooLarge { .. } => "Backups are limited to 2 GiB.",
        AdbError::DiskLow { .. } => "Free some disk space and try again.",
        AdbError::FreeSpaceUnknown => {
            "The free disk space couldn't be read, so nothing was saved. Check the disk and try again."
        }
        AdbError::Stalled => {
            "The device stopped sending the backup, so it was given up. Try again, or restart the device."
        }
        AdbError::Timeout => {
            "The backup wasn't confirmed and finished within 10 minutes. Try again and confirm it on the device screen."
        }
        _ => "Check that the device is still running and try again.",
    };
    failed(package, next, e.to_string())
}

fn unpack_error(package: &str, e: Unpack) -> UserError {
    let (next, details) = match e {
        Unpack::NotABackup(line) => {
            return uerr(
                format!("The device didn't send a backup of {package}"),
                "The device's backup service may be missing or busy. Try again, or restart the device.",
                line,
            );
        }
        Unpack::Format(BackupError::Encrypted) => {
            return uerr(
                "The backup is encrypted",
                "Encrypted backups aren't opened here. Try again and leave the password on the device screen empty.",
                "",
            );
        }
        Unpack::Format(BackupError::UnsupportedVersion(v)) => (
            "Backup format versions 1 to 5 can be read.".to_owned(),
            format!("Backup format version {v}"),
        ),
        Unpack::Format(BackupError::TooLarge) | Unpack::Untar(UntarError::TooLarge) => (
            "Backups are limited to 2 GiB once unpacked.".to_owned(),
            String::new(),
        ),
        Unpack::Format(BackupError::Truncated) => (
            "The backup ended before any data. Try again.".to_owned(),
            String::new(),
        ),
        Unpack::Format(BackupError::DiskLow) | Unpack::Untar(UntarError::DiskLow) => (
            "Free some disk space and try again.".to_owned(),
            String::new(),
        ),
        Unpack::Untar(UntarError::FreeSpaceUnknown) => (
            "The free disk space couldn't be read, so nothing was saved. Check the disk and try again."
                .to_owned(),
            String::new(),
        ),
        Unpack::Untar(UntarError::TooMany) => (
            "Backups are limited to 100,000 items.".to_owned(),
            String::new(),
        ),
        Unpack::Untar(UntarError::Empty) => (
            format!("{NOT_INCLUDED}, or the app doesn't allow backups."),
            String::new(),
        ),
        Unpack::Untar(UntarError::Unreadable(d)) => (
            "The device sent a backup that can't be read. Try again.".to_owned(),
            d,
        ),
        Unpack::Format(BackupError::Io(e))
        | Unpack::Untar(UntarError::Io(e))
        | Unpack::Io(e) => (
            "Check that your Downloads folder is writable.".to_owned(),
            e.to_string(),
        ),
        Unpack::Format(BackupError::NotABackup | BackupError::Cancelled)
        | Unpack::Untar(UntarError::Cancelled)
        | Unpack::Cancelled => ("Try again.".to_owned(), String::new()),
    };
    failed(package, next, details)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_notice_counts_files_and_skips() {
        let mut e = Extracted {
            files: 1,
            ..Default::default()
        };
        assert_eq!(saved_what(&e), "Backup (1 file)");
        e.files = 12;
        e.links_skipped = 1;
        e.names_skipped = 2;
        assert_eq!(saved_what(&e), "Backup (12 files, 3 skipped)");
        e.stopped_early = true;
        assert_eq!(
            saved_what(&e),
            "Backup (12 files, 3 skipped; the stream ended early)"
        );
    }

    #[test]
    fn backup_keys_are_their_own_kind() {
        assert_eq!(backup_key("com.a.b"), "backup:com.a.b");
        assert!(is_backup_key(&backup_key("com.a.b")));
        assert!(!is_backup_key("pull:/sdcard/backup:x"));
        assert!(!is_backup_key(super::super::SEARCH_KEY));
        assert_eq!(BACKUP_CAP, 2 * 1024 * 1024 * 1024);
        assert_eq!(BACKUP_IDLE, Duration::from_secs(30));
    }

    /// Live check on a Research device of the app: backs up a debuggable
    /// app (confirm on the device screen while it waits) and unpacks it.
    ///
    /// ```sh
    /// AEMU_LIVE_ADB=<adb path> AEMU_LIVE_ADB_PORT=<port> AEMU_LIVE_SERIAL=emulator-5554 \
    ///   AEMU_LIVE_BACKUP_PACKAGE=<debuggable app> \
    ///   cargo test -p aemu-core -- --ignored backup_live --nocapture
    /// ```
    #[tokio::test]
    #[ignore = "needs a running device and a tap on its screen; see the docs"]
    async fn backup_live() {
        let var = |n: &str| std::env::var(n).ok();
        let (Some(bin), Some(port), Some(serial), Some(package)) = (
            var("AEMU_LIVE_ADB"),
            var("AEMU_LIVE_ADB_PORT").and_then(|p| p.parse::<u16>().ok()),
            var("AEMU_LIVE_SERIAL"),
            var("AEMU_LIVE_BACKUP_PACKAGE"),
        ) else {
            eprintln!("backup_live skipped: set the AEMU_LIVE_* variables (see the docs)");
            return;
        };
        assert!(valid_package_name(&package));
        let adb = aemu_adb::Adb::new(bin.into(), port, Vec::new());
        let tmp = tempfile::tempdir().expect("tempdir");
        let stream = tmp.path().join("backup.ab");
        let limits = TransferLimits {
            max_bytes: BACKUP_CAP,
            min_free: 0,
            idle: Some(BACKUP_IDLE),
        };
        eprintln!("Confirm the backup on the device screen (leave the password empty)...");
        let unseen = std::sync::atomic::AtomicU64::new(0);
        let sent = adb
            .exec_out_to_file_after_confirm(
                &serial,
                &["bu", "backup", "-noapk", &package],
                &stream,
                limits,
                &unseen,
            )
            .await
            .expect("backup stream");
        eprintln!("{sent} bytes arrived");
        let unpacked =
            unpack(&stream, tmp.path(), &package, &AtomicBool::new(false)).expect("unpacked");
        eprintln!(
            "{} (only the manifest: {})",
            saved_what(&unpacked.extracted),
            unpacked.only_manifest
        );
        assert!(unpacked.item.join(&package).join("_manifest").is_file());
    }
}
