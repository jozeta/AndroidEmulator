//! Listing of an AVD's emulator snapshots.
use std::time::SystemTime;

use crate::avd::{Avd, dir_size};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub name: String,
    pub created: Option<SystemTime>,
    pub size: u64,
}

/// Snapshots are the directories under `snapshots/`; `default_boot` (the
/// automatic quick-boot snapshot) is skipped. Sorted by name.
pub fn list_snapshots(avd: &Avd) -> Vec<SnapshotInfo> {
    let Ok(entries) = std::fs::read_dir(avd.dir.join("snapshots")) else {
        return Vec::new();
    };
    let mut out: Vec<SnapshotInfo> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            if name == "default_boot" || !entry.file_type().ok()?.is_dir() {
                return None;
            }
            let meta = entry.metadata().ok();
            let created = meta
                .as_ref()
                .and_then(|m| m.created().or_else(|_| m.modified()).ok());
            Some(SnapshotInfo {
                size: dir_size(&entry.path()),
                name,
                created,
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}
