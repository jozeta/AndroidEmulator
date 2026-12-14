//! Emulator discovery files (`pid_<pid>.ini`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone)]
pub struct DiscoveryInfo {
    pub pid: u32,
    pub grpc_port: Option<u16>,
    pub grpc_token: Option<String>,
    pub avd_id: Option<String>,
    pub avd_dir: Option<PathBuf>,
    pub console_port: Option<u16>,
    pub adb_port: Option<u16>,
    pub emulator_version: Option<String>,
}

impl std::fmt::Debug for DiscoveryInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveryInfo")
            .field("pid", &self.pid)
            .field("grpc_port", &self.grpc_port)
            .field(
                "grpc_token",
                &self.grpc_token.as_ref().map(|_| "<redacted>"),
            )
            .field("avd_id", &self.avd_id)
            .field("avd_dir", &self.avd_dir)
            .field("console_port", &self.console_port)
            .field("adb_port", &self.adb_port)
            .field("emulator_version", &self.emulator_version)
            .finish()
    }
}

/// Parses the `key=value` lines of a discovery file. The `cmdline` key is
/// ignored on purpose (it can contain the token flag and paths).
pub fn parse_discovery(text: &str, pid: u32) -> DiscoveryInfo {
    let mut map: HashMap<&str, &str> = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.entry(k.trim()).or_insert(v.trim());
        }
    }
    let num = |k: &str| map.get(k).and_then(|v| v.parse::<u16>().ok());
    let text_of = |k: &str| {
        map.get(k)
            .filter(|v| !v.is_empty())
            .map(|v| (*v).to_string())
    };
    DiscoveryInfo {
        pid,
        grpc_port: num("grpc.port"),
        grpc_token: text_of("grpc.token"),
        avd_id: text_of("avd.id").or_else(|| text_of("avd.name")),
        avd_dir: text_of("avd.dir").map(PathBuf::from),
        console_port: num("port.serial"),
        adb_port: num("port.adb"),
        emulator_version: text_of("emulator.version"),
    }
}

/// Folders where the emulator writes `pid_<pid>.ini`, most likely first
/// (on Windows the temp dir comes first because it is the real location).
pub fn discovery_dirs(user_home: &Path) -> Vec<PathBuf> {
    let tail = Path::new("avd").join("running");
    let mut dirs: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "macos")]
    if let Some(base) = directories::BaseDirs::new() {
        dirs.push(
            base.home_dir()
                .join("Library/Caches/TemporaryItems")
                .join(&tail),
        );
    }
    dirs.push(std::env::temp_dir().join(&tail));
    dirs.push(user_home.join(&tail));
    let mut seen: Vec<PathBuf> = Vec::new();
    dirs.retain(|d| {
        let new = !seen.contains(d);
        if new {
            seen.push(d.clone());
        }
        new
    });
    dirs
}

/// A parsed discovery file with its file modification time.
pub(crate) struct Entry {
    pub info: DiscoveryInfo,
    pub modified: Option<SystemTime>,
}

fn pid_from_name(name: &str) -> Option<u32> {
    name.strip_prefix("pid_")?
        .strip_suffix(".ini")?
        .parse()
        .ok()
}

/// Unix: owned by the current user and not writable by group or others, so a
/// file planted in a shared temp folder is never trusted.
#[cfg(unix)]
fn trusted(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    meta.uid() == euid && meta.mode() & 0o022 == 0
}

#[cfg(not(unix))]
fn trusted(_meta: &std::fs::Metadata) -> bool {
    true
}

/// Reads every `pid_<pid>.ini` in `dirs` whose pid is alive and whose `avd.dir`
/// is a direct child of `our_avd_home` (both canonicalised). On unix, folders
/// and files that are not owned by us, are group/world-writable, or (files)
/// are symlinks are skipped. The pids found here are only ever probed for
/// liveness, never signalled.
pub(crate) fn scan_entries(dirs: &[PathBuf], our_avd_home: &Path) -> Vec<Entry> {
    let Ok(home) = std::fs::canonicalize(our_avd_home) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dir in dirs {
        if !std::fs::metadata(dir).is_ok_and(|m| m.is_dir() && trusted(&m)) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(pid) = name.to_str().and_then(pid_from_name) else {
                continue;
            };
            let path = ent.path();
            if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && trusted(&m)) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let info = parse_discovery(&text, pid);
            let ours = info
                .avd_dir
                .as_ref()
                .and_then(|d| std::fs::canonicalize(d).ok())
                .is_some_and(|d| d.parent() == Some(home.as_path()));
            if ours && pid_alive(pid) {
                let modified = ent.metadata().and_then(|m| m.modified()).ok();
                out.push(Entry { info, modified });
            }
        }
    }
    out
}

pub fn scan_running(dirs: &[PathBuf], our_avd_home: &Path) -> Vec<DiscoveryInfo> {
    scan_entries(dirs, our_avd_home)
        .into_iter()
        .map(|e| e.info)
        .collect()
}

/// Whether a process of ours with this pid exists (a pid we may not signal,
/// EPERM, belongs to someone else and counts as not alive).
#[cfg(unix)]
pub fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if pid == 0 {
        return false;
    }
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Whether a process with this pid exists and has not exited.
#[cfg(windows)]
pub fn pid_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: plain Win32 calls; the handle is closed before returning.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code) != 0;
        CloseHandle(handle);
        ok && code == STILL_ACTIVE as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "emulator.build=15917651\navd.id=Pixel_10\nemulator.version=37.1.11.0\nport.serial=5600\nport.adb=5601\navd.name=Pixel 10\navd.dir=/Users/zeta/.android/avd/Pixel_10.avd\ncmdline=\"/x/qemu\" \"-avd\" \"Pixel_10\" \"-grpc-use-token\"\ngrpc.token=REDACTED_TEST_TOKEN\nlauncher.dir=/x\ngrpc.allowlist=/x/a.json\ngrpc.port=8600\n";

    #[test]
    fn parse_discovery_reads_keys() {
        let d = parse_discovery(SAMPLE, 42);
        assert_eq!(d.pid, 42);
        assert_eq!(d.grpc_port, Some(8600));
        assert_eq!(d.grpc_token.as_deref(), Some("REDACTED_TEST_TOKEN"));
        assert_eq!(d.avd_id.as_deref(), Some("Pixel_10"));
        assert_eq!(
            d.avd_dir,
            Some(PathBuf::from("/Users/zeta/.android/avd/Pixel_10.avd"))
        );
        assert_eq!(d.console_port, Some(5600));
        assert_eq!(d.adb_port, Some(5601));
        assert_eq!(d.emulator_version.as_deref(), Some("37.1.11.0"));
    }

    #[test]
    fn avd_id_falls_back_to_name() {
        let d = parse_discovery("avd.name=Pixel 10\r\nport.serial=bogus\n", 1);
        assert_eq!(d.avd_id.as_deref(), Some("Pixel 10"));
        assert_eq!(d.console_port, None);
    }

    #[test]
    fn discovery_debug_redacts_token() {
        let d = parse_discovery(SAMPLE, 42);
        let s = format!("{d:?}");
        assert!(!s.contains("REDACTED_TEST_TOKEN"));
        assert!(s.contains("redacted"));
        assert!(s.contains("8600"));
    }

    #[test]
    fn discovery_dirs_include_fallbacks_without_duplicates() {
        let home = Path::new("/h/user");
        let dirs = discovery_dirs(home);
        assert!(dirs.contains(&home.join("avd").join("running")));
        assert!(dirs.contains(&std::env::temp_dir().join("avd").join("running")));
        let mut sorted = dirs.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), dirs.len());
        #[cfg(target_os = "macos")]
        assert!(dirs[0].ends_with("Library/Caches/TemporaryItems/avd/running"));
    }

    /// A run folder with one discovery file for this process naming
    /// `<tmp>/avd/A.avd`; returns `(tmp, run folder, discovery file, avd home)`.
    #[cfg(unix)]
    fn one_entry() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("avd");
        std::fs::create_dir_all(home.join("A.avd")).unwrap();
        let run = tmp.path().join("run");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = run.join(format!("pid_{}.ini", std::process::id()));
        std::fs::write(
            &file,
            format!("avd.id=A\navd.dir={}\n", home.join("A.avd").display()),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        (tmp, run, file, home)
    }

    #[cfg(unix)]
    #[test]
    fn writable_discovery_files_and_folders_are_not_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let (_tmp, run, file, home) = one_entry();
        assert_eq!(scan_running(std::slice::from_ref(&run), &home).len(), 1);
        for m in [0o666, 0o620, 0o602] {
            mode(&file, m);
            assert!(
                scan_running(std::slice::from_ref(&run), &home).is_empty(),
                "file mode {m:o} was trusted"
            );
        }
        mode(&file, 0o600);
        for m in [0o777, 0o770, 0o707] {
            mode(&run, m);
            assert!(
                scan_running(std::slice::from_ref(&run), &home).is_empty(),
                "folder mode {m:o} was trusted"
            );
        }
        mode(&run, 0o700);
        assert_eq!(scan_running(std::slice::from_ref(&run), &home).len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn foreign_owned_metadata_is_not_trusted() {
        use std::os::unix::fs::MetadataExt;
        let (_tmp, _run, file, _home) = one_entry();
        let meta = std::fs::metadata(&file).unwrap();
        assert!(trusted(&meta));
        // Files of another user can't be created without privileges, so the
        // owner check itself is tested on a file owned by root.
        let root_owned = std::fs::metadata("/").unwrap();
        // SAFETY: geteuid has no preconditions.
        if root_owned.uid() != unsafe { libc::geteuid() } {
            assert!(!trusted(&root_owned));
        }
    }

    #[test]
    fn debug_output_never_contains_the_token() {
        let d = parse_discovery("grpc.token=TOPSECRET-123\ngrpc.port=1\n", 7);
        for s in [
            format!("{d:?}"),
            format!("{d:#?}"),
            format!("{:?}", Some(&d)),
        ] {
            assert!(!s.contains("TOPSECRET-123"), "{s}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn scan_running_filters_foreign_and_dead() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("avd");
        let mine = home.join("A.avd");
        let other = tmp.path().join("other").join("B.avd");
        std::fs::create_dir_all(mine.join("sub")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let run = tmp.path().join("run");
        std::fs::create_dir_all(&run).unwrap();
        let w = |name: &str, dir: &Path| {
            std::fs::write(
                run.join(name),
                format!("avd.id=A\navd.dir={}\ngrpc.port=1\n", dir.display()),
            )
            .unwrap();
        };
        let me = std::process::id();
        let parent = std::os::unix::process::parent_id();
        w(&format!("pid_{me}.ini"), &mine);
        // dead pid
        w("pid_4000000.ini", &mine);
        // alive but a foreign avd dir
        w("pid_1.ini", &other);
        // alive but not a direct child of the avd home
        w(&format!("pid_{parent}.ini"), &mine.join("sub"));
        std::fs::write(run.join("junk.txt"), "x").unwrap();
        // a symlinked discovery file is never trusted
        let real = tmp.path().join("real.ini");
        std::fs::write(&real, format!("avd.id=A\navd.dir={}\n", mine.display())).unwrap();
        let mut sleeper = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        std::os::unix::fs::symlink(&real, run.join(format!("pid_{}.ini", sleeper.id()))).unwrap();
        let found = scan_running(&[run, tmp.path().join("missing")], &home);
        let _ = sleeper.kill();
        let _ = sleeper.wait();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].pid, me);
    }
}
