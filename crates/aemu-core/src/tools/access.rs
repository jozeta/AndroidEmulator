//! How a device path is reached: as root, as the shell user, or as an app
//! through `run-as` (Play Store devices can read a debuggable app's private
//! data that way, and nothing else under `/data`).

use super::Target;
use aemu_adb::valid_package_name;

/// Who runs a command that reads a device path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DataAccess {
    /// adbd runs as root: every path works as it is.
    Root,
    /// The shell user, for everything outside an app's private data.
    Shell,
    /// `run-as <package>` for a path inside that app's private data.
    RunAs(String),
    /// The shell user reached from a root adbd (Research devices) through
    /// `su 2000`, behind [`SHELL_USER_GUARD`]: the command runs only when
    /// the uid really is the shell user's, never as root. Only the save of
    /// shared storage uses it (see `save::save_on`).
    ShellUser,
}

/// The shell user's uid.
pub(crate) const SHELL_UID: &str = "2000";
/// Runs as `sh -c` under `su 2000` before every [`DataAccess::ShellUser`]
/// command: exits 125 (the command never runs and prints no marker, so the
/// step fails) unless the uid is the shell user's, else runs the command in
/// its place.
pub(crate) const SHELL_USER_GUARD: &str = r#"[ "$(id -u)" = 2000 ] || exit 125; exec "$@""#;
/// `$0` of [`SHELL_USER_GUARD`].
const SHELL_USER_GUARD_NAME: &str = "aemu-shell-user";

/// Who reads a device path, for the viewer's Properties: the same rule as
/// `DataAccess::for_path` (see [`access_kind`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessKind {
    /// adbd runs as root.
    Root,
    /// The shell user.
    Shell,
    /// `run-as <package>`, inside that app's private data.
    RunAs(String),
}

/// How `path` is reached on a device where adbd runs as root (`root`) or
/// not: root everywhere, else `run-as` inside an app's private data folder
/// and the shell user elsewhere.
pub fn access_kind(root: bool, path: &str) -> AccessKind {
    if root {
        return AccessKind::Root;
    }
    match app_data_package(path) {
        Some(package) => AccessKind::RunAs(package.to_owned()),
        None => AccessKind::Shell,
    }
}

impl DataAccess {
    /// The access that fits `path` on this target.
    pub(crate) fn for_path(t: &Target, path: &str) -> DataAccess {
        match access_kind(t.root, path) {
            AccessKind::Root => DataAccess::Root,
            AccessKind::Shell => DataAccess::Shell,
            AccessKind::RunAs(package) => DataAccess::RunAs(package),
        }
    }

    /// The argv words to put before a command: empty, `run-as <package>`,
    /// or `su 2000 sh -c <guard> <name>` for [`DataAccess::ShellUser`].
    pub(crate) fn prefix(&self) -> Vec<String> {
        match self {
            DataAccess::RunAs(p) => vec!["run-as".to_owned(), p.clone()],
            DataAccess::ShellUser => [
                "su",
                SHELL_UID,
                "sh",
                "-c",
                SHELL_USER_GUARD,
                SHELL_USER_GUARD_NAME,
            ]
            .map(str::to_owned)
            .to_vec(),
            DataAccess::Root | DataAccess::Shell => Vec::new(),
        }
    }

    /// The whole argv: the prefix followed by `args`.
    pub(crate) fn wrap(&self, args: &[&str]) -> Vec<String> {
        let mut argv = self.prefix();
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        argv
    }
}

/// The package whose private data folder `path` is in: the segment after
/// `/data/data/` or `/data/user/0/` (the owner's profile; other users get the
/// shell), when it is a valid package name. A `..` later in the path is safe:
/// `run-as` runs as that package's uid and the kernel decides what it may read.
fn app_data_package(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/data/")?;
    let after = if let Some(r) = rest.strip_prefix("data/") {
        r
    } else {
        let r = rest.strip_prefix("user/")?;
        r.strip_prefix("0/")?
    };
    let package = after.split('/').next()?;
    valid_package_name(package).then_some(package)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_adb::Adb;
    use aemu_avd::DeviceKind;
    use std::path::PathBuf;

    fn target(kind: DeviceKind, root: bool) -> Target {
        Target {
            adb: Adb::new(PathBuf::from("adb"), 5137, vec![]),
            serial: "emulator-5554".into(),
            kind,
            root,
            generation: 0,
            progress: Default::default(),
        }
    }

    /// `ShellUser` puts `su 2000` and the guard before the command, and the
    /// guard runs nothing under any other uid (as here).
    #[cfg(unix)]
    #[test]
    fn shell_user_drops_through_su_behind_the_guard() {
        let argv = DataAccess::ShellUser.wrap(&["sh", "-c", "x"]);
        assert_eq!(
            argv,
            [
                "su",
                "2000",
                "sh",
                "-c",
                SHELL_USER_GUARD,
                "aemu-shell-user",
                "sh",
                "-c",
                "x"
            ]
        );
        let dir = tempfile::tempdir().expect("dir");
        let made = dir.path().join("made");
        let status = std::process::Command::new("sh")
            .args(["-c", SHELL_USER_GUARD, "aemu-shell-user", "touch"])
            .arg(&made)
            .status()
            .expect("sh");
        if status.code() == Some(125) {
            assert!(!made.exists(), "the command never ran");
        } else {
            // Only the shell user's uid gets past the guard.
            assert!(made.exists());
        }
    }

    #[test]
    fn root_device_uses_root_everywhere() {
        let t = target(DeviceKind::Research, true);
        for p in ["/data/data/com.x/a", "/sdcard/a", "/system/bin"] {
            assert_eq!(DataAccess::for_path(&t, p), DataAccess::Root);
        }
        assert!(DataAccess::Root.prefix().is_empty());
    }

    #[test]
    fn play_store_data_path_uses_run_as() {
        let t = target(DeviceKind::PlayStore, false);
        for p in [
            "/data/data/com.x/databases/a.db",
            "/data/user/0/com.x/files",
            "/data/data/com.x",
        ] {
            assert_eq!(
                DataAccess::for_path(&t, p),
                DataAccess::RunAs("com.x".into()),
                "{p}"
            );
        }
    }

    #[test]
    fn play_store_sdcard_uses_shell() {
        let t = target(DeviceKind::PlayStore, false);
        for p in ["/sdcard/a", "/data/local/tmp/a", "/data", "/data/data"] {
            assert_eq!(DataAccess::for_path(&t, p), DataAccess::Shell, "{p}");
        }
    }

    #[test]
    fn bad_package_in_path_falls_back_to_shell() {
        let t = target(DeviceKind::PlayStore, false);
        for p in [
            "/data/data/../x",
            "/data/data/-r/a",
            "/data/data/a b/c",
            "/data/user/x/com.x/a",
            "/data/user/10/com.x/a",
            "/data//data/com.x",
            "/data/user/0",
            "/data/data/nodots/a",
        ] {
            assert_eq!(DataAccess::for_path(&t, p), DataAccess::Shell, "{p}");
        }
    }

    #[test]
    fn the_package_is_the_whole_path_segment() {
        let t = target(DeviceKind::PlayStore, false);
        assert_eq!(
            DataAccess::for_path(&t, "/data/data/com.ab/x"),
            DataAccess::RunAs("com.ab".into())
        );
        assert_ne!(
            DataAccess::for_path(&t, "/data/data/com.ab/x"),
            DataAccess::RunAs("com.a".into())
        );
        // Safe: the kernel checks what that uid may read.
        assert_eq!(
            DataAccess::for_path(&t, "/data/data/com.a/../com.b/x"),
            DataAccess::RunAs("com.a".into())
        );
    }

    /// `access_kind` gives what `DataAccess::for_path` gives, for every path
    /// of the four tables above.
    #[test]
    fn access_kind_matches_data_access() {
        let tables: [(bool, &[&str]); 4] = [
            (true, &["/data/data/com.x/a", "/sdcard/a", "/system/bin"]),
            (
                false,
                &[
                    "/data/data/com.x/databases/a.db",
                    "/data/user/0/com.x/files",
                    "/data/data/com.x",
                ],
            ),
            (
                false,
                &["/sdcard/a", "/data/local/tmp/a", "/data", "/data/data"],
            ),
            (
                false,
                &[
                    "/data/data/../x",
                    "/data/data/-r/a",
                    "/data/data/a b/c",
                    "/data/user/x/com.x/a",
                    "/data/user/10/com.x/a",
                    "/data//data/com.x",
                    "/data/user/0",
                    "/data/data/nodots/a",
                ],
            ),
        ];
        for (root, paths) in tables {
            let kind = if root {
                DeviceKind::Research
            } else {
                DeviceKind::PlayStore
            };
            let t = target(kind, root);
            for p in paths {
                let want = match DataAccess::for_path(&t, p) {
                    DataAccess::Root => AccessKind::Root,
                    DataAccess::Shell => AccessKind::Shell,
                    DataAccess::RunAs(pkg) => AccessKind::RunAs(pkg),
                    DataAccess::ShellUser => panic!("for_path never picks ShellUser"),
                };
                assert_eq!(access_kind(root, p), want, "{p}");
            }
        }
        assert_eq!(access_kind(true, "/data/data/com.x/a"), AccessKind::Root);
        assert_eq!(
            access_kind(false, "/data/data/com.x/a"),
            AccessKind::RunAs("com.x".into())
        );
        assert_eq!(access_kind(false, "/sdcard/a"), AccessKind::Shell);
    }

    #[test]
    fn run_as_wraps_as_one_argv_prefix() {
        let a = DataAccess::RunAs("com.x".into());
        assert_eq!(a.wrap(&["cat", "/x"]), ["run-as", "com.x", "cat", "/x"]);
        assert_eq!(a.prefix(), ["run-as", "com.x"]);
        assert_eq!(DataAccess::Shell.wrap(&["cat"]), ["cat"]);
    }

    #[test]
    fn read_marked_requires_the_marker() {
        use crate::tools::files::read_marked;
        assert_eq!(read_marked(b"abcMK".to_vec(), "MK"), Some(b"abc".to_vec()));
        assert_eq!(read_marked(b"MK".to_vec(), "MK"), Some(Vec::new()));
        assert_eq!(read_marked(b"abc".to_vec(), "MK"), None);
        assert_eq!(read_marked(b"K".to_vec(), "MK"), None);
    }
}
