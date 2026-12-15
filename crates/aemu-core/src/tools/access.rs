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
}

impl DataAccess {
    /// The access that fits `path` on this target.
    pub(crate) fn for_path(t: &Target, path: &str) -> DataAccess {
        if t.root {
            return DataAccess::Root;
        }
        match app_data_package(path) {
            Some(package) => DataAccess::RunAs(package.to_owned()),
            None => DataAccess::Shell,
        }
    }

    /// The argv words to put before a command: empty, or `run-as <package>`.
    pub(crate) fn prefix(&self) -> Vec<String> {
        match self {
            DataAccess::RunAs(p) => vec!["run-as".to_owned(), p.clone()],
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
/// `/data/data/` or `/data/user/<n>/`, when it is a valid package name.
fn app_data_package(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/data/")?;
    let after = if let Some(r) = rest.strip_prefix("data/") {
        r
    } else {
        let r = rest.strip_prefix("user/")?;
        let (user, r) = r.split_once('/')?;
        if user.is_empty() || !user.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        r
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
            "/data/user/0",
            "/data/data/nodots/a",
        ] {
            assert_eq!(DataAccess::for_path(&t, p), DataAccess::Shell, "{p}");
        }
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
