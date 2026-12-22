//! Components (SDK packages): the view for the UI, refresh, licenses,
//! installs with progress and cancel, and the acceleration check.

use crate::state::{SharedCore, uerr};
use crate::{ComponentsView, Event, ImageChoice};
use aemu_avd::{DeviceKind, android_version_name};
use aemu_emulator::emulator_env;
use aemu_platform::Host;
use aemu_sdk::{Channel, ComponentEvent, ComponentManager, License, LicenseStore, UserError};
use std::process::Stdio;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Components every device needs.
pub(crate) const BASE_COMPONENTS: [&str; 2] = ["emulator", "platform-tools"];
const ACCEL_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn view(core: &SharedCore) -> ComponentsView {
    let m = core.components.read().await;
    view_of(&m, core.settings().channel, &core.host)
}

// Frida's packages: offered only from the Frida tab, never in first run.
use aemu_sdk::is_frida_path as is_frida;

/// The view of `m`. Frida's packages are left out of `licenses_pending`, `missing_base` and
/// `images` (first run never asks for Frida's license); they still appear in `installed`
/// and `updates`.
fn view_of(m: &ComponentManager, channel: Channel, host: &Host) -> ComponentsView {
    let installed = m.installed();
    let missing_base: Vec<String> = m
        .missing(&BASE_COMPONENTS)
        .into_iter()
        .filter(|p| !is_frida(p))
        .collect();
    let updates = m
        .updates()
        .into_iter()
        .map(|(c, p)| (c.path, c.revision, p.revision))
        .collect();

    let mut pending: Vec<License> = vec![];
    let mut add_licenses = |path: &str| {
        if is_frida(path) {
            return;
        }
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
        for p in m.system_images(kind.tag_id(), channel) {
            let Some(sys) = &p.sys_img else { continue };
            if is_frida(&p.path)
                || !is_base_image(&p.path, &sys.api_level, &sys.tags, kind.tag_id())
                || images.iter().any(|i| i.package_path == p.path)
            {
                continue;
            }
            let is_installed = installed.iter().any(|c| c.path == p.path);
            if !is_installed {
                add_licenses(&p.path);
            }
            images.push(ImageChoice {
                kind,
                api_level: sys.api_level.clone(),
                android_version: android_version_name(&sys.api_level),
                package_path: p.path.clone(),
                abi: sys.abi.clone(),
                installed: is_installed,
                size: p.archive_for(host).map_or(0, |a| a.size),
                channel: p.channel,
                // Tablets come from device profiles; no tablet images in M1.
                tablet_image: false,
            });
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

/// The plain image of a kind: `system-images;android-<api>;<tag>;<abi>` with
/// only that tag. Variants (16 KB page size `*_ps16k`, extension-SDK
/// `android-<api>-extNN`, extra tags such as `ai_glasses_compatible`) are not
/// offered in M1.
fn is_base_image(path: &str, api_level: &str, tags: &[String], tag: &str) -> bool {
    let seg: Vec<&str> = path.split(';').collect();
    seg.len() == 4
        && seg[1] == format!("android-{api_level}")
        && seg[2] == tag
        && !tags.is_empty()
        && tags.iter().all(|t| t == tag)
}

pub(crate) async fn emit_view(core: &SharedCore) {
    let v = view(core).await;
    core.emit(Event::Components(v));
}

/// Fetches the component list from Google's repository, then sends the view
/// and the typed result (`Event::ComponentsRefreshed`). The fetch runs without
/// a lock on the manager (an install may be downloading meanwhile); the
/// write lock is only taken to swap the list in.
pub(crate) async fn refresh(core: SharedCore) {
    let fetcher = core.components.read().await.fetcher();
    let result = match fetcher.fetch().await {
        Ok(fetched) => {
            for w in fetched.warnings() {
                tracing::warn!("component source failed: {w}");
            }
            core.components.write().await.apply(fetched);
            Ok(())
        }
        Err(e) => Err(e),
    };
    let result = result.map_err(|e| {
        uerr(
            "Couldn't load the component list",
            "Check your internet connection and try again.",
            e.to_string(),
        )
    });
    emit_view(&core).await;
    core.emit(Event::ComponentsRefreshed(result));
}

/// Saves and applies new settings.
/// Saves the developer panel's width without touching the other settings.
pub(crate) async fn set_panel_width(core: SharedCore, width: u16) {
    let _writing = core.settings_write.lock().await;
    let mut settings = core.settings();
    settings.panel_width = crate::clamp_panel_width(width);
    if settings == core.settings() {
        return;
    }
    let (path, to_save) = (core.paths.settings_file.clone(), settings.clone());
    match tokio::task::spawn_blocking(move || to_save.save(&path)).await {
        Ok(Ok(())) => {
            *core.settings.lock().unwrap_or_else(|e| e.into_inner()) = settings;
        }
        Ok(Err(e)) => tracing::warn!("could not save the panel width: {e}"),
        Err(e) => tracing::warn!("could not save the panel width: {e}"),
    }
}

/// Saves the Traffic tab's choices without touching the other settings,
/// then tells every window the choices in use: the new ones, or after a
/// failed save the ones the core still holds.
pub(crate) async fn set_traffic_prefs(core: SharedCore, prefs: crate::TrafficPrefs) {
    if let Some(problem) = prefs.problem() {
        tracing::warn!("refused Traffic preferences: {problem}");
        return;
    }
    let _writing = core.settings_write.lock().await;
    let mut settings = core.settings();
    settings.traffic = prefs;
    if settings != core.settings() {
        let (path, to_save) = (core.paths.settings_file.clone(), settings.clone());
        match tokio::task::spawn_blocking(move || to_save.save(&path)).await {
            Ok(Ok(())) => {
                *core.settings.lock().unwrap_or_else(|e| e.into_inner()) = settings;
            }
            Ok(Err(e)) => tracing::warn!("could not save the Traffic preferences: {e}"),
            Err(e) => tracing::warn!("could not save the Traffic preferences: {e}"),
        }
    }
    core.emit(Event::TrafficPrefs(core.settings().traffic));
}

/// Changes the saved filters in the settings in use and on disk, then tells
/// the UI. `change` runs on the current settings; its refusal is reported.
async fn change_filters(
    core: SharedCore,
    change: impl FnOnce(&mut crate::Settings) -> Result<bool, UserError>,
) -> Result<(), UserError> {
    // One settings write at a time; the newest snapshot is written last.
    let _writing = core.settings_write.lock().await;
    let (before, settings) = {
        let mut guard = core.settings.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.clone();
        let mut next = before.clone();
        if !change(&mut next)? {
            return Ok(());
        }
        *guard = next.clone();
        (before, next)
    };
    let (path, to_save) = (core.paths.settings_file.clone(), settings.clone());
    let saved = tokio::task::spawn_blocking(move || to_save.save(&path))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
    if let Err(details) = saved {
        let mut guard = core.settings.lock().unwrap_or_else(|e| e.into_inner());
        if guard.saved_filters == settings.saved_filters {
            guard.saved_filters = before.saved_filters;
        }
        return Err(uerr(
            "Couldn't save the filters",
            "Check that the app's data folder is writable.",
            details,
        ));
    }
    core.emit(Event::SavedFilters(settings.saved_filters));
    Ok(())
}

pub(crate) async fn save_filter(
    core: SharedCore,
    filter: crate::SavedFilter,
) -> Result<(), UserError> {
    change_filters(core, |s| {
        s.add_saved_filter(&filter.name, &filter.query)?;
        Ok(true)
    })
    .await
}

pub(crate) async fn delete_filter(core: SharedCore, name: String) -> Result<(), UserError> {
    change_filters(core, |s| Ok(s.remove_saved_filter(&name))).await
}

pub(crate) async fn update_settings(
    core: SharedCore,
    mut settings: crate::Settings,
) -> Result<(), UserError> {
    let _writing = core.settings_write.lock().await;
    // Not part of the dialog: whatever was dragged, saved or chosen (the
    // certificate identities) since it opened stays.
    let live = core.settings();
    settings.panel_width = live.panel_width;
    settings.saved_filters = live.saved_filters.clone();
    settings.traffic = live.traffic.clone();
    settings.intercept = live.intercept.clone();
    settings.match_replace = live.match_replace.clone();
    settings.highlights = live.highlights.clone();
    settings.default_identity = live.default_identity.clone();
    settings.device_identities = live.device_identities.clone();
    // The AI connection's port changes only through `McpCommand`.
    settings.mcp = live.mcp.clone();
    // Reads the upstream CA file, if one is set: off the runtime.
    let check = settings.clone();
    tokio::task::spawn_blocking(move || check.validate())
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r)
        .map_err(|problem| {
            uerr(
                "These settings can't be used",
                "Change the value and try again.",
                problem,
            )
        })?;
    let path = core.paths.settings_file.clone();
    let to_save = settings.clone();
    tokio::task::spawn_blocking(move || to_save.save(&path))
        .await
        .map_err(|e| uerr("Couldn't save the settings", "Try again.", e.to_string()))?
        .map_err(|e| {
            uerr(
                "Couldn't save the settings",
                "Check that the app's data folder is writable.",
                e.to_string(),
            )
        })?;
    // The new value is live first: a history write that starts after this
    // sees "off" and writes nothing.
    *core.settings.lock().unwrap_or_else(|e| e.into_inner()) = settings.clone();
    if live.remember_history && !settings.remember_history {
        // Opting out also forgets what was saved, once the write that may be
        // running has finished.
        let _history = core.history_write.lock().await;
        let root = core.paths.root.clone();
        let failed = tokio::task::spawn_blocking(move || {
            let adb = crate::History::forget(&root, crate::HistoryKind::Adb);
            let shell = crate::History::forget(&root, crate::HistoryKind::Shell);
            adb.and(shell).err()
        })
        .await
        .ok()
        .flatten();
        if let Some(e) = failed {
            core.error(uerr(
                format!("Couldn't delete the saved history: {}", e.kind()),
                "Delete the history folder in the app's data folder yourself.",
                "",
            ));
        }
    }
    if !live.proxy.same_upstream(&settings.proxy) {
        crate::proxy::apply_upstream(&core).await;
    }
    core.components
        .write()
        .await
        .set_channel_max(settings.channel);
    emit_view(&core).await;
    core.emit(Event::Settings {
        restart_required: settings.adb_port != core.adb_port_setting,
        settings,
    });
    Ok(())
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
            drop(installs);
            let error = uerr(
                format!("{path} is already being installed"),
                "Wait for it to finish.",
                "",
            );
            core.emit(Event::InstallRejected { path, error });
            return Ok(());
        }
        installs.insert(path.clone(), token.clone());
    }
    let core = core.clone();
    tokio::spawn(async move {
        let is_emulator = path == "emulator";
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ComponentEvent>(64);
        let forward = {
            let core = core.clone();
            let requested = path.clone();
            tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    core.emit(Event::ComponentProgress(as_requested(ev, &requested)));
                }
            })
        };
        // Planned under the read lock, downloaded without it: refresh and
        // settings need the write lock meanwhile. The manager's install lock
        // still runs installs one at a time.
        let job = core.components.read().await.prepare_install(&path);
        tracing::info!("installing {path}");
        // Failures arrive as `ComponentEvent::Failed` with a user error.
        let installed = match job.run(tx, token).await {
            Ok(c) => {
                tracing::info!("installed {} {}", c.path, c.revision);
                true
            }
            Err(e) => {
                tracing::warn!("install of {path} failed: {e}");
                false
            }
        };
        let _ = forward.await;
        core.installs().remove(&path);
        emit_view(&core).await;
        // The acceleration check needs the emulator.
        if installed && is_emulator {
            check_accel(core.clone(), false).await;
        }
    });
    Ok(())
}

/// A dependency that fails makes the requested install fail: report it under
/// the requested path, so whoever asked sees exactly one ending.
fn as_requested(ev: ComponentEvent, requested: &str) -> ComponentEvent {
    match ev {
        ComponentEvent::Failed { error, .. } => ComponentEvent::Failed {
            path: requested.to_string(),
            error,
        },
        other => other,
    }
}

pub(crate) fn cancel(core: &SharedCore, path: &str) {
    if let Some(token) = core.installs().get(path) {
        token.cancel();
    }
}

/// Runs `emulator -accel-check` and reports it. Automatic runs (`explicit`
/// false) stay quiet when the emulator is missing or the check is switched
/// off; a requested run says why it can't run.
pub(crate) async fn check_accel(core: SharedCore, explicit: bool) {
    let bin = core.emulator_bin();
    if !bin.is_file() {
        if explicit {
            core.error(uerr(
                "The emulator isn't installed yet",
                "Install the components first; the check needs the emulator.",
                bin.display().to_string(),
            ));
        }
        return;
    }
    if !explicit && !core.knobs.check_accel {
        return;
    }
    let mut cmd = tokio::process::Command::new(&bin);
    cmd.arg("-accel-check")
        .envs(emulator_env(&core.paths, core.adb_port()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    aemu_platform::process::hide_console(&mut cmd);
    match tokio::time::timeout(ACCEL_CHECK_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => {
            // The framed answer is on stdout; stderr only helps when it is not.
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.push('\n');
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            let code = out.status.code().unwrap_or(-1);
            let status = aemu_platform::parse_accel_check(&text, code, &core.host);
            tracing::info!(?status, "acceleration check");
            core.emit(Event::Accel(status));
        }
        Ok(Err(e)) => report_accel_failure(&core, explicit, e.to_string()),
        Err(_) => report_accel_failure(&core, explicit, "timed out".into()),
    }
}

fn report_accel_failure(core: &SharedCore, explicit: bool, details: String) {
    tracing::warn!("acceleration check failed: {details}");
    if explicit {
        core.error(uerr(
            "Couldn't check hardware acceleration",
            "Try again in a moment.",
            details,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::is_base_image;

    #[test]
    fn only_plain_images_count() {
        let t = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let g = "google_apis";
        assert!(is_base_image(
            "system-images;android-36;google_apis;arm64-v8a",
            "36",
            &t(&[g]),
            g
        ));
        assert!(is_base_image(
            "system-images;android-36.1;google_apis;arm64-v8a",
            "36.1",
            &t(&[g]),
            g
        ));
        // 16 KB page size variant: other path segment and an extra tag.
        assert!(!is_base_image(
            "system-images;android-36;google_apis_ps16k;arm64-v8a",
            "36",
            &t(&[g, "page_size_16kb"]),
            g
        ));
        assert!(!is_base_image(
            "system-images;android-36;google_apis;arm64-v8a",
            "36",
            &t(&[g, "ai_glasses_compatible"]),
            g
        ));
        // Extension-SDK variant.
        assert!(!is_base_image(
            "system-images;android-36-ext18;google_apis;arm64-v8a",
            "36x",
            &t(&[g]),
            g
        ));
        // Play Store image when Research is asked for.
        assert!(!is_base_image(
            "system-images;android-36;google_apis_playstore;arm64-v8a",
            "36",
            &t(&[g]),
            g
        ));
        assert!(!is_base_image(
            "system-images;android-36;google_apis;arm64-v8a",
            "36",
            &[],
            g
        ));
    }
}

#[cfg(test)]
mod install_event_tests {
    use super::*;
    use aemu_sdk::Phase;

    #[test]
    fn a_failed_dependency_ends_the_requested_install() {
        let error = uerr("Download failed", "Try again.", "");
        let ev = ComponentEvent::Failed {
            path: "platform-tools".into(),
            error: error.clone(),
        };
        match as_requested(ev, "system-images;android-36;google_apis;arm64-v8a") {
            ComponentEvent::Failed { path, error: e } => {
                assert_eq!(path, "system-images;android-36;google_apis;arm64-v8a");
                assert_eq!(e, error);
            }
            other => panic!("{other:?}"),
        }
        let progress = ComponentEvent::Progress {
            path: "platform-tools".into(),
            phase: Phase::Downloading,
            done: 1,
            total: 2,
        };
        assert!(matches!(
            as_requested(progress, "x"),
            ComponentEvent::Progress { path, .. } if path == "platform-tools"
        ));
    }
}

#[cfg(test)]
mod frida_tests {
    use super::*;
    use aemu_platform::{AppPaths, Host};
    use aemu_sdk::{
        Archive, ArchiveFormat, Channel, Checksum, ComponentManager, ComponentSource,
        FRIDA_LICENSE_ID, FridaSource, RemotePackage, Repository, SdkError, SysImgDetails,
    };
    use futures::future::BoxFuture;

    /// Google's side: the base components and one Research image, all under one license.
    struct Google(String);

    impl ComponentSource for Google {
        fn name(&self) -> &str {
            "google"
        }
        fn fetch<'a>(
            &'a self,
            _client: &'a reqwest::Client,
        ) -> BoxFuture<'a, Result<Repository, SdkError>> {
            let pkg = |path: &str, sys_img: Option<SysImgDetails>| RemotePackage {
                path: path.into(),
                display_name: path.into(),
                revision: aemu_sdk::Revision {
                    major: 1,
                    ..Default::default()
                },
                channel: Channel::Stable,
                license_ref: Some("android-sdk-license".into()),
                dependencies: vec![],
                archives: vec![Archive {
                    host_os: None,
                    host_arch: None,
                    size: 10,
                    checksum: Checksum::Sha1("a".repeat(40)),
                    format: ArchiveFormat::Zip,
                    url: "https://dl.google.com/android/repository/x.zip".into(),
                }],
                sys_img,
                obsolete: false,
            };
            let image = pkg(
                &format!("system-images;android-36;google_apis;{}", self.0),
                Some(SysImgDetails {
                    api_level: "36".into(),
                    tags: vec!["google_apis".into()],
                    abi: self.0.clone(),
                    extension_level: None,
                }),
            );
            let repo = Repository {
                licenses: vec![License {
                    id: "android-sdk-license".into(),
                    text: "Terms".into(),
                }],
                packages: vec![pkg("emulator", None), pkg("platform-tools", None), image],
            };
            Box::pin(async move { Ok(repo) })
        }
    }

    #[tokio::test]
    async fn frida_license_not_in_first_run_pending() {
        let d = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(d.path().to_path_buf());
        let host = Host::current();
        let sources: Vec<Box<dyn ComponentSource>> = vec![
            Box::new(Google(host.image_abi().to_string())),
            Box::new(FridaSource),
        ];
        let mut m = ComponentManager::new(paths.clone(), host, sources);
        m.refresh().await.unwrap();
        // The Frida license is known to the manager and not accepted...
        assert!(m.licenses().iter().any(|l| l.id == FRIDA_LICENSE_ID));
        assert!(!m.required_licenses("frida;server;android-arm64").is_empty());

        let v = view_of(&m, Channel::Stable, &host);
        // ...but first run asks only for Google's.
        let ids: Vec<&str> = v.licenses_pending.iter().map(|l| l.id.as_str()).collect();
        assert_eq!(ids, ["android-sdk-license"]);
        assert_eq!(v.missing_base, ["emulator", "platform-tools"]);
        assert_eq!(v.images.len(), 1);
        assert!(
            v.images
                .iter()
                .all(|i| !i.package_path.starts_with("frida;"))
        );

        // An installed older Frida still shows in `installed` and `updates`.
        let dir = paths.sdk.join("frida/server/android-arm64");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(aemu_sdk::MARKER_FILE),
            "path = \"frida;server;android-arm64\"\nrevision = \"17.0.0\"\n",
        )
        .unwrap();
        let v = view_of(&m, Channel::Stable, &host);
        assert!(
            v.installed
                .iter()
                .any(|c| c.path == "frida;server;android-arm64")
        );
        assert!(
            v.updates
                .iter()
                .any(|(p, old, new)| p == "frida;server;android-arm64"
                    && old.to_string() == "17.0.0"
                    && new.to_string() == aemu_sdk::FRIDA_VERSION)
        );
        let ids: Vec<&str> = v.licenses_pending.iter().map(|l| l.id.as_str()).collect();
        assert_eq!(ids, ["android-sdk-license"]);
    }

    #[test]
    fn default_component_sources_include_frida() {
        let names: Vec<String> = crate::default_component_sources()
            .iter()
            .map(|s| s.name().to_string())
            .collect();
        assert_eq!(names.last().map(String::as_str), Some("frida"));
        assert!(names.len() > 1, "{names:?}");
    }
}
