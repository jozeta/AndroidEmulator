//! Helpers for spawning helper processes (emulator, adb) and the file manager.

/// Windows `CREATE_NO_WINDOW`: the child gets no console window.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Keeps a console program (emulator launcher, adb, the acceleration check)
/// from opening a console window on Windows. Does nothing elsewhere.
pub fn hide_console(cmd: &mut tokio::process::Command) {
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    #[cfg(not(windows))]
    let _ = cmd;
}

/// How to start the file manager on a path.
#[derive(Debug, PartialEq, Eq)]
pub struct Reveal {
    pub program: &'static str,
    pub args: Vec<std::ffi::OsString>,
    /// The (single) argument is a ready command-line fragment that must not
    /// be quoted again (Windows Explorer's `/select,"<path>"`).
    pub raw: bool,
}

/// Whether `path` is absolute on `os` (a Windows path is judged by its own
/// rules even when this runs elsewhere).
fn is_absolute_on(path: &std::path::Path, os: &str) -> bool {
    if os != "windows" {
        return path.is_absolute();
    }
    let t = path.to_string_lossy();
    let b = t.as_bytes();
    let drive =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    drive || t.starts_with("\\\\")
}

/// A Windows path without the `\\?\` extended prefix Explorer does not take
/// (`\\?\C:\x` is `C:\x`, `\\?\UNC\srv\share` is `\\srv\share`).
fn plain_windows_path(t: &str) -> String {
    if let Some(rest) = t.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = t.strip_prefix("\\\\?\\") {
        rest.to_owned()
    } else {
        t.to_owned()
    }
}

/// The program and arguments that show `path` selected in the system's file
/// manager: `open -R` (Finder), `explorer /select,` (Explorer), else the
/// folder with `xdg-open`. Never a shell line: `path` is one argument. `None`
/// for a relative path (it could be read as an option).
pub fn reveal_command(path: &std::path::Path, os: &str) -> Option<Reveal> {
    use std::ffi::OsString;
    if !is_absolute_on(path, os) {
        return None;
    }
    Some(match os {
        "macos" => Reveal {
            program: "open",
            args: vec!["-R".into(), path.as_os_str().to_owned()],
            raw: false,
        },
        "windows" => {
            // Explorer takes the whole `/select,"<path>"` as one raw
            // argument: quoted, a path with commas or spaces stays one path.
            let plain = plain_windows_path(&path.to_string_lossy());
            Reveal {
                program: "explorer",
                args: vec![OsString::from(format!("/select,\"{plain}\""))],
                raw: true,
            }
        }
        _ => {
            let dir = if path.is_dir() {
                path
            } else {
                path.parent().unwrap_or(path)
            };
            Reveal {
                program: "xdg-open",
                args: vec![dir.as_os_str().to_owned()],
                raw: false,
            }
        }
    })
}

/// Shows `path` in Finder / Explorer (selected). Returns whether the helper
/// program started; it is not waited for. A relative path is refused.
pub fn reveal_in_file_manager(path: &std::path::Path) -> bool {
    let Some(r) = reveal_command(path, std::env::consts::OS) else {
        return false;
    };
    let mut cmd = std::process::Command::new(r.program);
    #[cfg(windows)]
    if r.raw {
        use std::os::windows::process::CommandExt;
        for a in &r.args {
            cmd.raw_arg(a);
        }
    } else {
        cmd.args(&r.args);
    }
    #[cfg(not(windows))]
    cmd.args(&r.args);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|mut child| {
            // Reaped in the background; the file manager outlives it.
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn the_file_manager_is_asked_to_select_the_path_as_one_argument() {
        let p = Path::new("/Users/a b/Downloads/AndroidEmulator/x;rm -rf.apk");
        let r = reveal_command(p, "macos").unwrap();
        assert_eq!(r.program, "open");
        assert_eq!(
            r.args,
            ["-R", "/Users/a b/Downloads/AndroidEmulator/x;rm -rf.apk"]
        );
        assert!(!r.raw);
        let r = reveal_command(Path::new("/tmp/does-not-exist/x"), "linux").unwrap();
        assert_eq!((r.program, r.args.len()), ("xdg-open", 1));
    }

    #[test]
    fn a_windows_path_is_one_quoted_raw_argument_even_with_commas() {
        let r = reveal_command(Path::new(r"C:\Users\a, b\x,y.apk"), "windows").unwrap();
        assert_eq!(r.program, "explorer");
        assert!(r.raw);
        assert_eq!(r.args, [r#"/select,"C:\Users\a, b\x,y.apk""#]);
        // The extended prefix is dropped.
        let r = reveal_command(Path::new(r"\\?\C:\Users\a\x.apk"), "windows").unwrap();
        assert_eq!(r.args, [r#"/select,"C:\Users\a\x.apk""#]);
        let r = reveal_command(Path::new(r"\\?\UNC\srv\share\x.apk"), "windows").unwrap();
        assert_eq!(r.args, [r#"/select,"\\srv\share\x.apk""#]);
    }

    #[test]
    fn a_relative_path_is_refused_so_it_cannot_be_read_as_an_option() {
        for os in ["macos", "windows", "linux"] {
            for p in ["-R", "--help", "x.apk", "./x", r"..\x", ""] {
                assert!(reveal_command(Path::new(p), os).is_none(), "{os} {p}");
            }
        }
        assert!(!reveal_in_file_manager(Path::new("-R")));
    }
}
