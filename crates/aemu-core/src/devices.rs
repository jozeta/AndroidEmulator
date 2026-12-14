//! Device list and AVD file operations (create, edit, clone, delete,
//! snapshot removal while stopped).

use crate::DeviceSummary;
use crate::state::{BusyGuard, Core, SharedCore, busy, is_active, uerr};
use aemu_avd::{
    Avd, AvdError, AvdSpec, android_version_name, clone_avd, create_avd, delete_avd, dir_size,
    is_locked, list_avds, list_snapshots, update_hardware,
};
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::path::Path;

/// Run state and recording flag of each device with an emulator process.
pub(crate) type LiveStates = HashMap<String, (RunState, bool)>;

const LOCKED_TITLE: &str = "This device's files are still in use";
const LOCKED_NEXT: &str = "If no emulator is running, wait a moment and try again.";

/// A snapshot of the runtime states (cheap; taken in order of changes).
pub(crate) fn live_states(core: &Core) -> LiveStates {
    core.live()
        .iter()
        .map(|(id, l)| (id.clone(), (l.state.clone(), l.recording.is_some())))
        .collect()
}

/// Every device with its state, sorted by display name. Reads the disk
/// (sizes, snapshots), so it runs on a blocking thread.
pub(crate) fn summaries(avd_home: &Path, states: &LiveStates) -> Vec<DeviceSummary> {
    list_avds(avd_home)
        .into_iter()
        .map(|a| {
            let (state, recording) = states
                .get(&a.id)
                .cloned()
                .unwrap_or((RunState::Stopped, false));
            let api_level = a.api_level();
            DeviceSummary {
                android_version: android_version_name(&api_level),
                kind: a.meta.kind,
                form_factor: a.form_factor(),
                abi: a.abi(),
                resolution: a.resolution(),
                last_used: a.meta.last_used.clone(),
                disk_bytes: dir_size(&a.dir),
                snapshots: list_snapshots(&a),
                id: a.id,
                display_name: a.display_name,
                api_level,
                state,
                recording,
            }
        })
        .collect()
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

pub(crate) fn create(core: &Core, spec: &AvdSpec) -> Result<(), UserError> {
    create_avd(&core.paths.avd_home, spec)
        .map_err(|e| avd_error(e, "Couldn't create the device"))?;
    core.emit_devices();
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
    in_background(core, guard, move || {
        clone_avd(&home, &avd, &name)
            .map(|_| ())
            .map_err(|e| avd_error(e, "Couldn't clone the device"))
    });
    Ok(())
}

/// Checks now, deletes in the background. The device is busy meanwhile.
pub(crate) fn delete(core: &SharedCore, id: &str) -> Result<(), UserError> {
    let avd = find_avd(core, id)?;
    ensure_stopped(core, &avd, "delete")?;
    let guard = core.mark_busy(id).ok_or_else(|| busy(&avd.display_name))?;
    core.live().remove(id);
    core.frames.remove(id);
    let home = core.paths.avd_home.clone();
    in_background(core, guard, move || {
        delete_avd(&home, &avd).map_err(|e| avd_error(e, "Couldn't delete the device"))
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
