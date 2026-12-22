//! One sweeper for the temporary folders the app leaves when it ends without
//! cleaning up (killed during a pull, a crash with a database copy open, a
//! proxy spill folder): at the next start, folders of ours older than a
//! limit are removed.

use std::path::Path;
use std::time::{Duration, SystemTime};

/// The prefixes of the temporary folders in `<data>/tmp` that the start-up
/// sweeper removes old leftovers of: database copies, flow spill folders,
/// loaded sessions, app analysis runs, workspace imports, DEX dump copies
/// and the patch flow's unsigned repacks (never `<data>/patched/` itself,
/// which isn't in `<data>/tmp`).
pub(crate) fn swept_prefixes() -> [&'static str; 7] {
    [
        crate::tools::DB_COPY_PREFIX,
        "flows-",
        crate::proxy::SESSION_PREFIX,
        crate::apkscan::APK_DIR_PREFIX,
        crate::workspace::IMPORT_PREFIX,
        crate::frida::DUMP_HOST_PREFIX,
        crate::patch::WORK_PREFIX,
    ]
}

/// Removes only the patch flow's own `.tmp` leftovers in `<data>/patched/`
/// (a crash between signing and the rename); the patched APKs themselves
/// are never cleaned automatically (M7 D19.1). Blocking.
pub(crate) fn sweep_patched(paths: &aemu_platform::AppPaths) {
    crate::patch::sweep_patched(&paths.patched);
}

/// Removes the folders in `dir` whose name is one of `prefixes` followed by
/// nothing or by our generated suffix (lower-hex digits, ASCII digits and
/// `-`), last changed more than `older_than` ago. Only real folders are
/// touched (a file or a link with such a name stays); a failure is only
/// logged. Blocking.
pub fn sweep_stale(dir: &Path, prefixes: &[&str], older_than: Duration) {
    sweep_stale_at(dir, prefixes, older_than, SystemTime::now());
}

/// [`sweep_stale`] as if it were `now`.
pub(crate) fn sweep_stale_at(dir: &Path, prefixes: &[&str], older_than: Duration, now: SystemTime) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_str().is_some_and(|n| is_ours(n, prefixes)) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > older_than);
        if meta.is_dir()
            && stale
            && let Err(e) = std::fs::remove_dir_all(&path)
        {
            tracing::warn!(error = %e, "could not remove an old temporary folder");
        }
    }
}

/// How old a half-made or half-deleted workspace folder must be before the
/// sweeper removes it (no create or delete takes that long).
pub(crate) const WORKSPACE_LEFTOVER_AGE: Duration = Duration::from_secs(10 * 60);

/// Removes the `.deleting-<id>` and `.creating-<id>` folders a crash left
/// in `<data>/workspaces`, and the old temporary files (`*.tmp`) a crash
/// during a Save or a manifest write left in a workspace's folder and its
/// `traffic` and `captures` folders. Blocking.
pub(crate) fn sweep_workspaces(paths: &aemu_platform::AppPaths) {
    sweep_workspaces_at(paths, SystemTime::now());
}

/// [`sweep_workspaces`] as if it were `now`.
pub(crate) fn sweep_workspaces_at(paths: &aemu_platform::AppPaths, now: SystemTime) {
    sweep_stale_at(
        &paths.workspaces,
        &[
            crate::workspace::DELETING_PREFIX,
            crate::workspace::CREATING_PREFIX,
        ],
        WORKSPACE_LEFTOVER_AGE,
        now,
    );
    let Ok(entries) = std::fs::read_dir(&paths.workspaces) else {
        return;
    };
    for entry in entries.flatten() {
        let is_workspace = entry
            .file_name()
            .to_str()
            .and_then(crate::workspace::WorkspaceId::parse)
            .is_some()
            && entry.file_type().is_ok_and(|t| t.is_dir());
        if !is_workspace {
            continue;
        }
        let folder = entry.path();
        for dir in [
            folder.clone(),
            folder.join(crate::workspace::TRAFFIC_DIR),
            folder.join(crate::workspace::CAPTURES_DIR),
        ] {
            sweep_tmp_files(&dir, now);
        }
    }
}

/// Removes the plain `*.tmp` files in `dir` (never through a link) older
/// than [`WORKSPACE_LEFTOVER_AGE`].
fn sweep_tmp_files(dir: &Path, now: SystemTime) {
    let real_dir = std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir());
    if !real_dir {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.ends_with(".tmp"))
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > WORKSPACE_LEFTOVER_AGE);
        if meta.is_file()
            && stale
            && let Err(e) = std::fs::remove_file(&path)
        {
            tracing::warn!(error = %e, "could not remove an old temporary file");
        }
    }
}

/// `prefix` plus nothing, or plus lower-hex digits and `-`.
fn is_ours(name: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| {
        name.strip_prefix(p).is_some_and(|rest| {
            rest.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn sweep_removes_only_old_prefixed_folders() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ours = [
            "db-0123456789abcdef",
            "db-0123456789abcdef-2",
            "flows-00ff00ff00ff00ff",
            ".pull",
            ".pull-3",
        ];
        let others = [
            "db-x",
            "db-0123456789abcdeg",
            "dbx",
            "flows-run-X",
            ".pull-x",
            ".pullish",
            "pull",
            "kept",
        ];
        for name in ours.iter().chain(&others) {
            std::fs::create_dir(d.join(name)).unwrap();
        }
        std::fs::write(d.join(ours[0]).join("a.db"), b"x").unwrap();
        // A file under such a name is not a folder of ours.
        std::fs::write(d.join("db-fedcba9876543210"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.join("kept"), d.join("flows-abc")).unwrap();
        let prefixes = ["db-", "flows-", ".pull"];
        let all = names(d);
        // Fresh folders may be in use: kept.
        sweep_stale_at(d, &prefixes, Duration::from_secs(3600), SystemTime::now());
        assert_eq!(names(d), all);
        let later = SystemTime::now() + Duration::from_secs(2 * 3600);
        sweep_stale_at(d, &prefixes, Duration::from_secs(3600), later);
        let mut left: Vec<String> = others.iter().map(|s| (*s).to_owned()).collect();
        left.push("db-fedcba9876543210".into());
        #[cfg(unix)]
        left.push("flows-abc".into());
        left.sort();
        assert_eq!(names(d), left);
        assert!(d.join("kept").is_dir(), "a link's target is never touched");
        // Only the given prefixes count.
        std::fs::create_dir(d.join("db-0000")).unwrap();
        sweep_stale_at(d, &["flows-"], Duration::ZERO, later);
        assert!(d.join("db-0000").exists());
        // The real clock: a zero age removes a folder that exists now.
        std::thread::sleep(Duration::from_millis(20));
        sweep_stale(d, &["db-"], Duration::ZERO);
        assert!(!d.join("db-0000").exists());
        // A missing folder is fine.
        sweep_stale(&d.join("missing"), &prefixes, Duration::ZERO);
    }
}
