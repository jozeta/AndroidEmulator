//! The device file browser (list, pull, push) and the private host-side
//! saving that exports share. Everything saved from device data is readable
//! by the owner only (unix), because it can contain an app's private data.

use super::{Target, ToolUpdate, target};
use crate::media::{exports_dir, free_path, safe_file_name};
use crate::state::{SharedCore, uerr};
use aemu_adb::{AdbError, validate_remote_path};
use aemu_avd::DeviceKind;
use aemu_sdk::UserError;
use std::path::{Path, PathBuf};

fn bad_path() -> UserError {
    uerr(
        "That isn't a device path",
        "Use a full path such as /sdcard.",
        "",
    )
}

/// The exports folder, created if needed.
pub(super) fn ensure_exports(core: &SharedCore) -> Result<PathBuf, UserError> {
    let dir = exports_dir(core);
    std::fs::create_dir_all(&dir).map_err(|e| {
        uerr(
            "Couldn't save the file",
            "Check that your Downloads folder exists and is writable.",
            e.to_string(),
        )
    })?;
    Ok(dir)
}

/// A new directory at `path`, readable by the owner only (unix).
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

/// A fresh private directory `<dir>/<stem>` (`-2`, `-3`, ... if taken).
pub(super) fn new_private_dir(dir: &Path, stem: &str) -> std::io::Result<PathBuf> {
    let mut n = 1;
    loop {
        let p = if n == 1 {
            dir.join(stem)
        } else {
            dir.join(format!("{stem}-{n}"))
        };
        match create_private_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Files 0600 and folders 0700, links left alone. No-op off unix.
pub(super) fn make_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.is_dir() {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
            if let Ok(rd) = std::fs::read_dir(path) {
                for e in rd.flatten() {
                    make_private(&e.path());
                }
            }
        } else if meta.is_file() {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn remove_any(path: &Path) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        let _ = std::fs::remove_dir_all(path);
    } else {
        let _ = std::fs::remove_file(path);
    }
}

pub(super) fn pull_error(what: &str, e: &AdbError) -> UserError {
    uerr(
        format!("Couldn't save {what}"),
        "Check that the file still exists on the device and try again.",
        e.to_string(),
    )
}

/// Pulls `remote` to `dest` without ever exposing it to other users: the pull
/// goes into a private temporary folder next to `dest`, is made private, and
/// is then moved into place.
pub(super) async fn pull_private(t: &Target, remote: &str, dest: &Path) -> Result<(), UserError> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let tmp = new_private_dir(parent, ".pull").map_err(|e| {
        uerr(
            "Couldn't save the file",
            "Check the folder is writable.",
            e.to_string(),
        )
    })?;
    let part = tmp.join("item");
    let pulled = t.adb.pull(&t.serial, remote, &part).await;
    let result = match pulled {
        Ok(()) => {
            make_private(&part);
            std::fs::rename(&part, dest).map_err(|e| {
                uerr(
                    "Couldn't save the file",
                    "Check the folder is writable.",
                    e.to_string(),
                )
            })
        }
        Err(e) => Err(pull_error("the file", &e)),
    };
    remove_any(&tmp);
    result
}

/// `<dir>/<name>`, or `<stem>-2.<ext>` etc. if that exists.
fn unique_in(dir: &Path, name: &str) -> PathBuf {
    let direct = dir.join(name);
    if !direct.exists() {
        return direct;
    }
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => free_path(dir, stem, ext),
        _ => {
            let mut n = 2;
            loop {
                let p = dir.join(format!("{name}-{n}"));
                if !p.exists() {
                    return p;
                }
                n += 1;
            }
        }
    }
}

pub(crate) async fn list(
    core: &SharedCore,
    id: &str,
    path: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    Ok(vec![list_files(&t, path).await?])
}

async fn list_files(t: &Target, path: &str) -> Result<ToolUpdate, UserError> {
    match t.adb.list_dir(&t.serial, path).await {
        Ok(listing) => Ok(ToolUpdate::Files {
            path: path.to_owned(),
            listing,
        }),
        Err(AdbError::DeviceRefused { reason }) => {
            let next = match t.kind {
                DeviceKind::PlayStore => {
                    "Play Store devices can't read system folders. Use a Research device."
                }
                DeviceKind::Research => "See Details.",
            };
            Err(uerr(format!("Couldn't open {path}"), next, reason))
        }
        Err(e) => Err(uerr(
            format!("Couldn't open {path}"),
            "Try again in a moment.",
            e.to_string(),
        )),
    }
}

pub(crate) async fn pull(
    core: &SharedCore,
    id: &str,
    remote: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(remote).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let exports = ensure_exports(core)?;
    let last = remote
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    let dest = unique_in(&exports, &safe_file_name(last));
    pull_private(&t, remote, &dest).await?;
    Ok(vec![ToolUpdate::Saved {
        what: "File".into(),
        path: dest,
    }])
}

pub(crate) async fn push(
    core: &SharedCore,
    id: &str,
    local: &[PathBuf],
    remote_dir: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(remote_dir).map_err(|_| bad_path())?;
    if local.is_empty() {
        return Err(uerr(
            "Nothing to copy",
            "Choose at least one file or folder.",
            "",
        ));
    }
    if let Some(missing) = local.iter().find(|p| std::fs::metadata(p).is_err()) {
        return Err(uerr(
            "Couldn't find that file",
            "Choose a file or folder that exists on this computer.",
            missing.display().to_string(),
        ));
    }
    let t = target(core, id).await?;
    for p in local {
        let name = p.file_name().map_or_else(
            || p.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        t.adb
            .push(&t.serial, p, remote_dir)
            .await
            .map_err(|e| match e {
                AdbError::DeviceRefused { reason } => uerr(
                    format!("Couldn't copy {name}"),
                    "The device refused. See Details.",
                    reason,
                ),
                e => uerr(
                    format!("Couldn't copy {name}"),
                    "Check that the folder exists and can be written to.",
                    e.to_string(),
                ),
            })?;
    }
    let mut out = vec![ToolUpdate::Done(format!(
        "Copied {} item(s) to {remote_dir}",
        local.len()
    ))];
    out.push(match list_files(&t, remote_dir).await {
        Ok(u) => u,
        Err(e) => ToolUpdate::Failed(e),
    });
    Ok(out)
}
