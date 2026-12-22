//! Device list and AVD file operations (create, edit, clone, delete,
//! snapshot removal while stopped).

use crate::state::{BusyGuard, Core, SharedCore, busy, is_active, uerr};
use crate::{DeviceSummary, Event};
use aemu_avd::{
    Avd, AvdError, AvdSpec, android_version_name, clone_avd, create_avd, delete_avd, dir_size,
    is_locked, list_avds, list_snapshots, update_hardware,
};
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::path::Path;

/// What the core knows about a device with an emulator process.
#[derive(Debug, Clone)]
pub(crate) struct LiveState {
    pub state: RunState,
    pub recording: bool,
    pub screen_on: Option<bool>,
}

pub(crate) type LiveStates = HashMap<String, LiveState>;

const LOCKED_TITLE: &str = "This device's files are still in use";
const LOCKED_NEXT: &str = "If no emulator is running, wait a moment and try again.";

/// A snapshot of the runtime states (cheap; taken in order of changes).
pub(crate) fn live_states(core: &Core) -> LiveStates {
    core.live()
        .iter()
        .map(|(id, l)| {
            let live = LiveState {
                state: l.state.clone(),
                recording: l.recording.is_some(),
                screen_on: l.screen_on,
            };
            (id.clone(), live)
        })
        .collect()
}

/// Every device with its state, sorted by display name. Reads the disk
/// (sizes, snapshots), so it runs on a blocking thread.
pub(crate) fn summaries(avd_home: &Path, states: &LiveStates) -> Vec<DeviceSummary> {
    list_avds(avd_home)
        .into_iter()
        .map(|a| {
            let LiveState {
                state,
                recording,
                screen_on,
            } = states.get(&a.id).cloned().unwrap_or(LiveState {
                state: RunState::Stopped,
                recording: false,
                screen_on: None,
            });
            let api_level = a.api_level();
            // The screen only matters while the device runs.
            let screen_on = screen_on.filter(|_| state == RunState::Running);
            DeviceSummary {
                android_version: android_version_name(&api_level),
                kind: a.meta.kind,
                form_factor: a.form_factor(),
                abi: a.abi(),
                resolution: a.resolution(),
                last_used: a.meta.last_used.clone(),
                chrome_fix: a.meta.chrome_fix_on(),
                disk_bytes: dir_size(&a.dir),
                ram_mb: config_number(&a, "hw.ramSize"),
                cores: config_number(&a, "hw.cpu.ncore"),
                storage_gb: a
                    .config
                    .get("disk.dataPartition.size")
                    .and_then(parse_size_gb),
                snapshots: list_snapshots(&a),
                id: a.id,
                display_name: a.display_name,
                api_level,
                state,
                recording,
                screen_on,
            }
        })
        .collect()
}

fn config_number(avd: &Avd, key: &str) -> Option<u32> {
    avd.config.get(key).and_then(|v| v.trim().parse().ok())
}

/// A size such as `10G`, `10240M` or a plain byte count, in whole GB
/// (rounded up). `None` for anything else.
fn parse_size_gb(text: &str) -> Option<u32> {
    const GB: u64 = 1024 * 1024 * 1024;
    let text = text.trim();
    let digits_end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let n: u64 = text[..digits_end].parse().ok()?;
    let unit: u64 = match text[digits_end..].trim().to_ascii_uppercase().as_str() {
        "G" | "GB" => GB,
        "M" | "MB" => 1024 * 1024,
        "K" | "KB" => 1024,
        "" => 1,
        _ => return None,
    };
    u32::try_from(n.checked_mul(unit)?.div_ceil(GB)).ok()
}

pub(crate) fn find_avd(core: &Core, id: &str) -> Result<Avd, UserError> {
    list_avds(&core.paths.avd_home)
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| {
            uerr(
                "Device not found",
                "It may have been deleted. The list has been refreshed.",
                format!("no AVD with id {id}"),
            )
        })
}

/// Refuses while the device runs (per our supervisor), its files are being
/// copied or deleted, or they are locked.
fn ensure_stopped(core: &Core, avd: &Avd, verb: &str) -> Result<(), UserError> {
    if core.is_busy(&avd.id) {
        return Err(busy(&avd.display_name));
    }
    if is_active(&core.state_of(&avd.id)) {
        return Err(uerr(
            format!("Stop the device to {verb} it"),
            format!("Stop {} first, then {verb} it.", avd.display_name),
            "",
        ));
    }
    if is_locked(avd) {
        return Err(uerr(
            LOCKED_TITLE,
            LOCKED_NEXT,
            format!("{} has *.lock files", avd.id),
        ));
    }
    Ok(())
}

/// Maps an AVD error to what the user sees; `title` is the generic fallback.
fn avd_error(e: AvdError, title: &str) -> UserError {
    match e {
        AvdError::InvalidName(why) => uerr(
            "That name can't be used",
            "Choose another name.",
            format!("The name is not valid: {why}"),
        ),
        AvdError::Ini(err) => uerr(
            "That name can't be used",
            "Choose a name without line breaks or leading or trailing spaces.",
            err.to_string(),
        ),
        AvdError::Locked(id) => uerr(LOCKED_TITLE, LOCKED_NEXT, format!("{id} is locked")),
        other => uerr(
            title,
            "Try again; see Details for the technical cause.",
            other.to_string(),
        ),
    }
}

/// Creates the device and answers with `Event::DeviceCreated` (the failure
/// is not also reported as a generic `Event::Error`).
pub(crate) fn create(core: &Core, spec: &AvdSpec) -> Result<(), UserError> {
    let result = create_avd(&core.paths.avd_home, spec)
        .map(|avd| avd.id)
        .map_err(|e| avd_error(e, "Couldn't create the device"));
    let created = result.is_ok();
    core.emit(Event::DeviceCreated(result));
    if created {
        core.emit_devices();
    }
    Ok(())
}

pub(crate) fn edit(
    core: &Core,
    id: &str,
    display_name: &str,
    ram_mb: u32,
    cores: u32,
    storage_gb: u32,
) -> Result<(), UserError> {
    let mut avd = find_avd(core, id)?;
    ensure_stopped(core, &avd, "edit")?;
    if !(512..=65_536).contains(&ram_mb)
        || !(1..=64).contains(&cores)
        || !(1..=1024).contains(&storage_gb)
    {
        return Err(uerr(
            "Check the device settings",
            "Memory must be 512 MB to 64 GB, cores 1 to 64 and storage 1 to 1024 GB.",
            format!("ram_mb={ram_mb} cores={cores} storage_gb={storage_gb}"),
        ));
    }
    update_hardware(&mut avd, ram_mb, cores, storage_gb, display_name)
        .map_err(|e| avd_error(e, "Couldn't save the changes"))?;
    core.emit_devices();
    Ok(())
}

/// Runs a slow file operation on a blocking thread, holding the device's busy
/// mark until it is done, then reports its error or refreshes the list.
fn in_background(
    core: &SharedCore,
    guard: BusyGuard,
    work: impl FnOnce() -> Result<(), UserError> + Send + 'static,
) {
    let core = core.clone();
    tokio::spawn(async move {
        let result = tokio::task::spawn_blocking(work).await.unwrap_or_else(|e| {
            Err(uerr(
                "Something went wrong",
                "Try again; see Details for the technical cause.",
                e.to_string(),
            ))
        });
        drop(guard);
        if let Err(e) = result {
            core.error(e);
        }
        core.emit_devices();
    });
}

/// Checks now, copies in the background. The source is busy meanwhile.
pub(crate) fn clone(core: &SharedCore, id: &str, new_name: &str) -> Result<(), UserError> {
    let avd = find_avd(core, id)?;
    ensure_stopped(core, &avd, "clone")?;
    let guard = core.mark_busy(id).ok_or_else(|| busy(&avd.display_name))?;
    let (home, name) = (core.paths.avd_home.clone(), new_name.to_string());
    let ui = crate::ui_state::UiStateStore::new(&core.paths.root);
    in_background(core, guard, move || {
        let copy =
            clone_avd(&home, &avd, &name).map_err(|e| avd_error(e, "Couldn't clone the device"))?;
        // The copy opens with the same view settings.
        if let Err(e) = ui.copy(&avd.id, &copy.id) {
            tracing::warn!("couldn't copy the view settings: {}", e.kind());
        }
        Ok(())
    });
    Ok(())
}

/// Checks now, deletes in the background. The device is busy meanwhile.
pub(crate) fn delete(core: &SharedCore, id: &str) -> Result<(), UserError> {
    let avd = find_avd(core, id)?;
    ensure_stopped(core, &avd, "delete")?;
    let guard = core.mark_busy(id).ok_or_else(|| busy(&avd.display_name))?;
    core.live().remove(id);
    drop(core.kept_db_copies.take(id));
    core.frames.remove(id);
    core.markers.forget(id);
    let home = core.paths.avd_home.clone();
    let ui = crate::ui_state::UiStateStore::new(&core.paths.root);
    let backups = crate::filebackup::BackupStore::new(core.paths.backups.clone());
    let (c, id) = (core.clone(), id.to_owned());
    tokio::spawn(async move {
        let result = tokio::task::spawn_blocking(move || {
            delete_avd(&home, &avd).map_err(|e| avd_error(e, "Couldn't delete the device"))?;
            // A later device with the same id starts with the defaults.
            if let Err(e) = ui.remove(&avd.id) {
                tracing::warn!("couldn't remove the view settings: {}", e.kind());
            }
            // Its backups of edited files go with it.
            backups.delete_device(&avd.id);
            Ok(())
        })
        .await
        .unwrap_or_else(|e| {
            Err(uerr(
                "Something went wrong",
                "Try again; see Details for the technical cause.",
                e.to_string(),
            ))
        });
        drop(guard);
        match result {
            Ok(()) => {
                // Its workspace stays, unlinked ("Device missing").
                crate::workspace::device_closed(&c, &id);
                // A later device with the same id must not inherit its choice.
                crate::certs::forget_device(&c, &id).await;
            }
            Err(e) => c.error(e),
        }
        c.emit_devices();
    });
    Ok(())
}

/// Deletes a snapshot of a stopped device from disk (in the background).
/// Only names that `list_snapshots` reports (real folders under `snapshots/`)
/// are accepted.
pub(crate) fn delete_snapshot_files(
    core: &SharedCore,
    id: &str,
    name: &str,
) -> Result<(), UserError> {
    let avd = find_avd(core, id)?;
    ensure_stopped(core, &avd, "change")?;
    if !list_snapshots(&avd).iter().any(|s| s.name == name) {
        return Err(uerr(
            "Snapshot not found",
            "The list has been refreshed.",
            format!("no snapshot named {name:?}"),
        ));
    }
    let guard = core.mark_busy(id).ok_or_else(|| busy(&avd.display_name))?;
    let dir = avd.dir.join("snapshots").join(name);
    in_background(core, guard, move || {
        std::fs::remove_dir_all(dir).map_err(|e| {
            uerr(
                "Couldn't delete the snapshot",
                "Try again; see Details for the technical cause.",
                e.to_string(),
            )
        })
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_size_gb;

    #[test]
    fn size_in_gb() {
        assert_eq!(parse_size_gb("10G"), Some(10));
        assert_eq!(parse_size_gb(" 6GB "), Some(6));
        assert_eq!(parse_size_gb("2048M"), Some(2));
        assert_eq!(parse_size_gb("1500M"), Some(2));
        assert_eq!(parse_size_gb("10737418240"), Some(10));
        assert_eq!(parse_size_gb(""), None);
        assert_eq!(parse_size_gb("lots"), None);
        assert_eq!(parse_size_gb("10X"), None);
        assert_eq!(parse_size_gb("99999999999999999999G"), None);
    }
}
