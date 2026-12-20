//! APK install and app control.

use super::files::{RemoveOnDrop, candidate, ensure_exports, new_private_dir, pull_private};
use super::{AppAction, AppDetail, ToolUpdate, target};
use crate::media::{safe_file_name, timestamp};
use crate::state::{SharedCore, uerr};
use aemu_adb::{
    AdbError, AppOpMode, TransferLimits, first_line, is_tar, parse_app_ops, parse_dumpsys_package,
    parse_permissions, valid_app_op, valid_package_name, valid_permission,
};
use aemu_avd::DeviceKind;
use aemu_sdk::UserError;
use std::io::Read;
use std::path::Path;

/// The error for a failed install; `reason` is the device's own answer
/// (for example `INSTALL_FAILED_OLDER_SDK`).
pub(crate) fn install_error(file_name: &str, reason: &str) -> UserError {
    let next = match reason {
        "INSTALL_FAILED_NO_MATCHING_ABIS" => {
            "The app has no code for this device's CPU (arm64 on Apple Silicon Macs, x86_64 on Windows)."
        }
        "INSTALL_FAILED_OLDER_SDK" => {
            "The app needs a newer Android version. Create a device with a newer version."
        }
        "INSTALL_FAILED_UPDATE_INCOMPATIBLE" => {
            "A version of this app with another signature is installed. Uninstall it on the device first (Settings > Apps)."
        }
        "INSTALL_FAILED_VERSION_DOWNGRADE" => {
            "A newer version of this app is installed. Uninstall it on the device first (Settings > Apps)."
        }
        "INSTALL_FAILED_INSUFFICIENT_STORAGE" => {
            "The device is out of storage. Give it more storage in Edit, or delete apps."
        }
        _ => "See Details for the device's answer.",
    };
    uerr(format!("Couldn't install {file_name}"), next, reason)
}

fn not_an_apk() -> UserError {
    uerr(
        "That file isn't an APK",
        "Choose an .apk file. Split bundles (.apks, .xapk, .aab) aren't supported yet.",
        "",
    )
}

/// A regular file (links followed) named `*.apk` that starts with the zip
/// signature.
fn check_apk(path: &Path) -> Result<(), UserError> {
    let is_file = std::fs::metadata(path).is_ok_and(|m| m.is_file());
    let ext_ok = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("apk"));
    if !is_file || !ext_ok {
        return Err(not_an_apk());
    }
    let mut magic = [0u8; 4];
    let read = std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic));
    if read.is_err() || magic != *b"PK\x03\x04" {
        return Err(not_an_apk());
    }
    Ok(())
}

pub(crate) async fn install(
    core: &SharedCore,
    id: &str,
    path: &Path,
) -> Result<ToolUpdate, UserError> {
    check_apk(path)?;
    let file_name = path
        .file_name()
        .map_or_else(|| "the file".into(), |n| n.to_string_lossy().into_owned());
    let t = target(core, id).await?;
    match t.adb.install_apk(&t.serial, path).await {
        Ok(()) => Ok(ToolUpdate::Installed { file_name }),
        Err(AdbError::DeviceRefused { reason }) => Err(install_error(&file_name, &reason)),
        Err(e) => Err(install_error(&file_name, &e.to_string())),
    }
}

pub(crate) async fn list(
    core: &SharedCore,
    id: &str,
    include_system: bool,
) -> Result<ToolUpdate, UserError> {
    let t = target(core, id).await?;
    let apps = t
        .adb
        .list_packages(&t.serial, include_system)
        .await
        .map_err(|e| {
            uerr(
                "Couldn't list the apps",
                "Try again in a moment.",
                e.to_string(),
            )
        })?;
    Ok(ToolUpdate::Apps(apps))
}

/// The info card of one app: its `dumpsys package` section read into
/// [`aemu_adb::AppInfo`].
pub(crate) async fn detail(
    core: &SharedCore,
    id: &str,
    package: &str,
) -> Result<ToolUpdate, UserError> {
    if !valid_package_name(package) {
        return Err(bad_package());
    }
    let t = target(core, id).await?;
    let dump = t.adb.app_dump(&t.serial, package).await.map_err(|e| {
        uerr(
            format!("Couldn't read {package}"),
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    let info = parse_dumpsys_package(&dump.text, package).ok_or_else(|| {
        uerr(
            "That app isn't installed",
            "Choose an app from the list.",
            "",
        )
    })?;
    let debuggable = t.adb.is_debuggable(&t.serial, package).await.ok();
    // The app-ops are a bonus: when they can't be read the card has none.
    let (ops, ops_cut) = match t.adb.app_ops(&t.serial, package).await {
        Ok(out) => (parse_app_ops(&out.text), out.cut),
        Err(_) => (vec![], false),
    };
    Ok(ToolUpdate::AppDetail(Box::new(AppDetail {
        info,
        debuggable,
        permissions: parse_permissions(&dump.text, package),
        ops,
        cut: dump.cut || ops_cut,
    })))
}

/// Grants or revokes one permission of an app and answers with the card read
/// again. The device decides what may change; its refusal is the details.
pub(crate) async fn set_permission(
    core: &SharedCore,
    id: &str,
    package: &str,
    permission: &str,
    grant: bool,
) -> Result<ToolUpdate, UserError> {
    if !valid_package_name(package) {
        return Err(bad_package());
    }
    if !valid_permission(permission) {
        return Err(uerr(
            "That isn't a permission name",
            "Choose a permission from the list.",
            "",
        ));
    }
    let t = target(core, id).await?;
    let verb = if grant { "grant" } else { "revoke" };
    t.adb
        .set_permission(&t.serial, package, permission, grant)
        .await
        .map_err(|e| {
            uerr(
                format!("Couldn't {verb} the permission"),
                "Only runtime permissions of the app can be changed.",
                refusal(&e),
            )
        })?;
    detail(core, id, package).await
}

/// Sets one app-op of an app and answers with the card read again.
pub(crate) async fn set_app_op(
    core: &SharedCore,
    id: &str,
    package: &str,
    op: &str,
    mode: AppOpMode,
) -> Result<ToolUpdate, UserError> {
    if !valid_package_name(package) {
        return Err(bad_package());
    }
    if !valid_app_op(op) {
        return Err(uerr(
            "That isn't an app-op name",
            "Choose an operation from the list.",
            "",
        ));
    }
    let t = target(core, id).await?;
    t.adb
        .set_app_op(&t.serial, package, op, mode)
        .await
        .map_err(|e| {
            uerr(
                "Couldn't change the app-op",
                "The device refused it.",
                refusal(&e),
            )
        })?;
    detail(core, id, package).await
}

/// The device's own words for a refusal, or the error's text.
fn refusal(e: &AdbError) -> String {
    match e {
        AdbError::DeviceRefused { reason } => reason.clone(),
        e => e.to_string(),
    }
}

pub(crate) async fn control(
    core: &SharedCore,
    id: &str,
    package: &str,
    action: AppAction,
) -> Result<ToolUpdate, UserError> {
    if !valid_package_name(package) {
        return Err(uerr(
            "That isn't a package name",
            "Choose an app from the list.",
            "",
        ));
    }
    let t = target(core, id).await?;
    let (verb, done) = match action {
        AppAction::Launch => ("open", "Opened"),
        AppAction::Stop => ("stop", "Stopped"),
        AppAction::Restart => ("restart", "Restarted"),
    };
    let fail = |e: AdbError| match e {
        AdbError::DeviceRefused { reason } if reason == "no launcher activity" => uerr(
            format!("Couldn't {verb} {package}"),
            "This app has no launcher icon, so it can't be opened from here.",
            reason,
        ),
        e => uerr(
            format!("Couldn't {verb} {package}"),
            "Try again in a moment.",
            e.to_string(),
        ),
    };
    if matches!(action, AppAction::Stop | AppAction::Restart) {
        t.adb.force_stop(&t.serial, package).await.map_err(fail)?;
    }
    if matches!(action, AppAction::Launch | AppAction::Restart) {
        t.adb.launch_app(&t.serial, package).await.map_err(fail)?;
    }
    Ok(ToolUpdate::Done(format!("{done} {package}")))
}

fn bad_package() -> UserError {
    uerr(
        "That isn't a package name",
        "Choose an app from the list.",
        "",
    )
}

/// The start of an export's file name: the package name made a safe file
/// name (Windows device names such as `com1.evil` are prefixed), then `ts`.
fn export_stem(package: &str, ts: &str) -> String {
    format!("{}-{ts}", safe_file_name(package))
}

/// Pulls an app's APK (or every split of it, into a new folder) to the
/// exports folder.
pub(crate) async fn export_apk(
    core: &SharedCore,
    id: &str,
    package: &str,
) -> Result<ToolUpdate, UserError> {
    if !valid_package_name(package) {
        return Err(bad_package());
    }
    let t = target(core, id).await?;
    let paths = t.adb.apk_paths(&t.serial, package).await.map_err(|e| {
        uerr(
            format!("Couldn't read {package}"),
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    let exports = ensure_exports(core)?;
    let stem = export_stem(package, &timestamp());
    let saved = match paths.as_slice() {
        [] => {
            return Err(uerr(
                "That app isn't installed",
                "Choose an app from the list.",
                "",
            ));
        }
        [one] => pull_private(&t, one, &exports, &format!("{stem}.apk")).await?,
        many => {
            let dir = new_private_dir(&exports, &stem).map_err(|e| {
                uerr(
                    "Couldn't save the file",
                    "Check that your Downloads folder is writable.",
                    e.to_string(),
                )
            })?;
            let mut cleanup = RemoveOnDrop::new(&dir);
            for remote in many {
                let name = super::untar::host_file_name(remote.rsplit('/').next().unwrap_or(""));
                // Two splits with the same name keep both (`base-2.apk`).
                pull_private(&t, remote, &dir, &name).await?;
            }
            cleanup.disarm();
            dir
        }
    };
    Ok(ToolUpdate::Saved {
        what: "APK".into(),
        path: saved,
    })
}

/// Saves an app's data folder as a tar: as root on a Research device, with
/// `run-as` (debuggable apps only) on a Play Store device.
pub(crate) async fn export_app_data(
    core: &SharedCore,
    id: &str,
    package: &str,
) -> Result<ToolUpdate, UserError> {
    if !valid_package_name(package) {
        return Err(bad_package());
    }
    let t = target(core, id).await?;
    let exports = ensure_exports(core)?;
    let name = format!(
        "{}.tar",
        export_stem(package, &format!("data-{}", timestamp()))
    );
    let (args, play_store): (Vec<&str>, bool) = match t.kind {
        DeviceKind::Research => {
            t.require_root()?;
            (vec!["tar", "-cf", "-", "-C", "/data/data", package], false)
        }
        DeviceKind::PlayStore => (vec!["run-as", package, "tar", "-cf", "-", "."], true),
    };
    let failed =
        |next: &str, details: String| uerr("Couldn't export the app's data", next, details);
    // The file is created exclusively, so a clash (a second export in the same
    // second) moves on to the next name instead of replacing the first.
    let mut n = 1;
    let dest = loop {
        let dest = exports.join(candidate(&name, n));
        match t
            .adb
            .exec_out_to_file_counted(
                &t.serial,
                &args,
                &dest,
                TransferLimits::DEFAULT,
                &t.progress,
            )
            .await
        {
            Ok(_) => break dest,
            Err(AdbError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => {
                n += 1;
            }
            Err(AdbError::TooLarge { .. }) => {
                return Err(failed(
                    "The app's data is larger than 2 GiB. Copy its folders with the file browser instead.",
                    String::new(),
                ));
            }
            Err(e @ AdbError::DiskLow { .. }) => {
                return Err(failed("Free some disk space and try again.", e.to_string()));
            }
            Err(e) => {
                return Err(failed(
                    "See Details for the device's answer.",
                    e.to_string(),
                ));
            }
        }
    };
    if !is_tar(&dest) {
        let line = first_line(&dest);
        if let Err(e) = std::fs::remove_file(&dest) {
            tracing::warn!(error = %e, "could not remove a failed export");
        }
        let next = if play_store && line.contains("not debuggable") {
            "Only debuggable apps can be exported on Play Store devices. Use a Research device for other apps."
        } else {
            "See Details for the device's answer."
        };
        return Err(failed(next, line));
    }
    Ok(ToolUpdate::Saved {
        what: "App data".into(),
        path: dest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_errors_explain_the_known_reasons() {
        let e = install_error("a.apk", "INSTALL_FAILED_OLDER_SDK");
        assert_eq!(e.title, "Couldn't install a.apk");
        assert!(e.next_step.contains("newer Android version"));
        assert_eq!(e.details, "INSTALL_FAILED_OLDER_SDK");
        for (reason, part) in [
            ("INSTALL_FAILED_UPDATE_INCOMPATIBLE", "another signature"),
            ("INSTALL_FAILED_VERSION_DOWNGRADE", "newer version"),
            ("INSTALL_FAILED_INSUFFICIENT_STORAGE", "out of storage"),
            ("SOMETHING_ELSE", "See Details"),
        ] {
            assert!(install_error("a.apk", reason).next_step.contains(part));
        }
    }

    #[test]
    fn export_names_from_package_names_are_safe_file_names() {
        // `com1.evil` would open the COM1 device on Windows.
        assert_eq!(
            export_stem("com1.evil", "20261215-101010"),
            "_com1.evil-20261215-101010"
        );
        assert_eq!(export_stem("con.x", "t"), "_con.x-t");
        assert_eq!(export_stem("com.example.notes", "t"), "com.example.notes-t");
        // A long package name keeps its timestamp (and so its extension).
        let long = format!("a.{}", "b".repeat(250));
        assert!(export_stem(&long, "t").ends_with("-t"));
    }

    #[test]
    fn check_apk_accepts_only_real_apks() {
        let dir = tempfile::tempdir().unwrap();
        let ok = dir.path().join("A.APK");
        std::fs::write(&ok, b"PK\x03\x04rest").unwrap();
        assert!(check_apk(&ok).is_ok());
        let short = dir.path().join("short.apk");
        std::fs::write(&short, b"PK").unwrap();
        assert!(check_apk(&short).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link.apk");
            std::os::unix::fs::symlink(&ok, &link).unwrap();
            assert!(check_apk(&link).is_ok());
        }
    }
}
