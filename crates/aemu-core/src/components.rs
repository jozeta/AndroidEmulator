//! Components (SDK packages): the view for the UI, refresh, licenses,
//! installs with progress and cancel, and the acceleration check.

use crate::state::{SharedCore, uerr};
use crate::{ComponentsView, Event, ImageChoice};
use aemu_avd::{DeviceKind, android_version_name};
use aemu_emulator::emulator_env;
use aemu_sdk::{ComponentEvent, License, LicenseStore, UserError};
use std::process::Stdio;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Components every device needs.
pub(crate) const BASE_COMPONENTS: [&str; 2] = ["emulator", "platform-tools"];
const ACCEL_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn view(core: &SharedCore) -> ComponentsView {
    let m = core.components.read().await;
    let channel = core.settings.channel;
    let installed = m.installed();
    let missing_base = m.missing(&BASE_COMPONENTS);
    let updates = m
        .updates()
        .into_iter()
        .map(|(c, p)| (c.path, c.revision, p.revision))
        .collect();

    let mut pending: Vec<License> = vec![];
    let mut add_licenses = |path: &str| {
        for l in m.required_licenses(path) {
            if !pending.iter().any(|p| p.id == l.id) {
                pending.push(l.clone());
            }
        }
    };
    for path in &missing_base {
        add_licenses(path);
    }

    let mut images: Vec<ImageChoice> = vec![];
    for kind in [DeviceKind::PlayStore, DeviceKind::Research] {
        let tablet_tag = format!("{}_tablet", kind.tag_id());
        for (tag, tablet_image) in [(kind.tag_id(), false), (tablet_tag.as_str(), true)] {
            for p in m.system_images(tag, channel) {
                if images.iter().any(|i| i.package_path == p.path) {
                    continue;
                }
                let Some(sys) = &p.sys_img else { continue };
                let is_installed = installed.iter().any(|c| c.path == p.path);
                if !is_installed {
                    add_licenses(&p.path);
                }
                images.push(ImageChoice {
                    kind,
                    api_level: sys.api_level.clone(),
                    android_version: android_version_name(&sys.api_level),
                    package_path: p.path.clone(),
                    installed: is_installed,
                    size: p.archive_for(&core.host).map_or(0, |a| a.size),
                    channel: p.channel,
                    tablet_image,
                });
            }
        }
    }

    ComponentsView {
        licenses_pending: pending,
        installed,
        missing_base,
        updates,
        images,
    }
}

pub(crate) async fn emit_view(core: &SharedCore) {
    let v = view(core).await;
    core.emit(Event::Components(v));
}

/// Fetches the component list from Google's repository, then sends the view.
pub(crate) async fn refresh(core: SharedCore) {
    let result = {
        let mut m = core.components.write().await;
        let r = m.refresh().await;
        for w in m.warnings() {
            tracing::warn!("component source failed: {w}");
        }
        r
    };
    if let Err(e) = result {
        core.error(uerr(
            "Couldn't load the component list",
            "Check your internet connection and try again.",
            e.to_string(),
        ));
    }
    emit_view(&core).await;
}

pub(crate) async fn accept_license(core: SharedCore, id: String) -> Result<(), UserError> {
    let license = {
        let m = core.components.read().await;
        m.licenses().iter().find(|l| l.id == id).cloned()
    };
    let license = license.ok_or_else(|| {
        uerr(
            "License not found",
            "Refresh the component list and try again.",
            format!("unknown license id {id:?}"),
        )
    })?;
    LicenseStore::new(&core.paths.sdk)
        .accept(&license)
        .map_err(|e| {
            uerr(
                "Couldn't save the license acceptance",
                "Check that the app's data folder is writable.",
                e.to_string(),
            )
        })?;
    emit_view(&core).await;
    Ok(())
}

/// Starts installing `path` (and missing dependencies) in the background.
pub(crate) fn install(core: &SharedCore, path: String) -> Result<(), UserError> {
    let token = CancellationToken::new();
    {
        let mut installs = core.installs();
        if installs.contains_key(&path) {
            return Err(uerr(
                format!("{path} is already being installed"),
                "Wait for it to finish.",
                "",
            ));
        }
        installs.insert(path.clone(), token.clone());
    }
    let core = core.clone();
    tokio::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ComponentEvent>(64);
        let forward = {
            let core = core.clone();
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    core.emit(Event::ComponentProgress(ev));
                }
            })
        };
        {
            let m = core.components.read().await;
            // Failures arrive as `ComponentEvent::Failed` with a user error.
            if let Err(e) = m.install(&path, tx, token).await {
                tracing::warn!("install of {path} failed: {e}");
            }
        }
        let _ = forward.await;
        core.installs().remove(&path);
        emit_view(&core).await;
    });
    Ok(())
}

pub(crate) fn cancel(core: &SharedCore, path: &str) {
    if let Some(token) = core.installs().get(path) {
        token.cancel();
    }
}

/// Runs `emulator -accel-check` (if the emulator is installed) and reports it.
pub(crate) async fn check_accel(core: SharedCore) {
    let bin = core.emulator_bin();
    if !core.knobs.check_accel || !bin.is_file() {
        return;
    }
    let mut cmd = tokio::process::Command::new(&bin);
    cmd.arg("-accel-check")
        .envs(emulator_env(&core.paths, core.settings.adb_port))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    match tokio::time::timeout(ACCEL_CHECK_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let code = out.status.code().unwrap_or(-1);
            core.emit(Event::Accel(aemu_platform::parse_accel_check(
                &stdout, code, &core.host,
            )));
        }
        Ok(Err(e)) => tracing::warn!("could not run the acceleration check: {e}"),
        Err(_) => tracing::warn!("the acceleration check timed out"),
    }
}
