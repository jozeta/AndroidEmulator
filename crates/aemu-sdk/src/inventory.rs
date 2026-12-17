//! Installed-component inventory: marker files written by the installer.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::repo::Revision;

/// Name of the marker file written into every installed component directory.
pub const MARKER_FILE: &str = "aemu-package.toml";

/// How deep below the SDK root a marker may sit (`system-images/<api>/<tag>/<abi>` is 4).
const MAX_DEPTH: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledComponent {
    pub path: String,
    pub revision: Revision,
    pub dir: PathBuf,
}

/// On-disk marker. Only `path` and `revision` are needed to read it back.
#[derive(Serialize, Deserialize)]
pub(crate) struct Marker {
    pub path: String,
    pub revision: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha1: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default)]
    pub installed_at: String,
}

/// Parse the `Display` form of a [`Revision`] (`1.2.3` or `1.2.3-rc4`).
pub(crate) fn parse_revision(text: &str) -> Option<Revision> {
    let (nums, preview) = match text.split_once("-rc") {
        Some((n, p)) => (n, Some(p.parse().ok()?)),
        None => (text, None),
    };
    let mut parts = nums.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let micro = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Revision {
        major,
        minor,
        micro,
        preview,
    })
}

fn read_marker(dir: &Path) -> Option<InstalledComponent> {
    let text = std::fs::read_to_string(dir.join(MARKER_FILE)).ok()?;
    let marker: Marker = toml::from_str(&text).ok()?;
    Some(InstalledComponent {
        path: marker.path,
        revision: parse_revision(&marker.revision)?,
        dir: dir.to_path_buf(),
    })
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<InstalledComponent>) {
    if let Some(component) = read_marker(dir) {
        out.push(component);
        return;
    }
    if depth >= MAX_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == ".staging" || name.ends_with(".previous") {
            continue;
        }
        // `file_type` does not follow symlinks, so links are never walked.
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            walk(&entry.path(), depth + 1, out);
        }
    }
}

/// Every installed component below `sdk_root`, sorted by package path.
pub fn scan_installed(sdk_root: &Path) -> Vec<InstalledComponent> {
    let mut out = Vec::new();
    walk(sdk_root, 0, &mut out);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}
