//! APK install and app control.

use super::{AppAction, ToolUpdate, target};
use crate::state::{SharedCore, uerr};
use aemu_adb::{AdbError, valid_package_name};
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
