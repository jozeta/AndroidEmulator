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

/// The program and arguments that show `path` selected in the system's file
/// manager: `open -R` (Finder), `explorer /select,` (Explorer), else the
/// folder with `xdg-open`. Never a shell line: `path` is one argument.
pub fn reveal_command(path: &std::path::Path, os: &str) -> (&'static str, Vec<std::ffi::OsString>) {
    use std::ffi::OsString;
    match os {
        "macos" => ("open", vec!["-R".into(), path.as_os_str().to_owned()]),
        "windows" => {
            let mut arg = OsString::from("/select,");
            arg.push(path.as_os_str());
            ("explorer", vec![arg])
        }
        _ => {
            let dir = if path.is_dir() {
                path
            } else {
                path.parent().unwrap_or(path)
            };
            ("xdg-open", vec![dir.as_os_str().to_owned()])
        }
    }
}

/// Shows `path` in Finder / Explorer (selected). Returns whether the helper
/// program started; it is not waited for.
pub fn reveal_in_file_manager(path: &std::path::Path) -> bool {
    let (program, args) = reveal_command(path, std::env::consts::OS);
    std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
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
        let (prog, args) = reveal_command(p, "macos");
        assert_eq!(prog, "open");
        assert_eq!(
            args,
            ["-R", "/Users/a b/Downloads/AndroidEmulator/x;rm -rf.apk"]
        );
        let (prog, args) = reveal_command(Path::new(r"C:\Users\a\x.apk"), "windows");
        assert_eq!(prog, "explorer");
        assert_eq!(args, [r"/select,C:\Users\a\x.apk"]);
        let (prog, args) = reveal_command(Path::new("/tmp/does-not-exist/x"), "linux");
        assert_eq!((prog, args.len()), ("xdg-open", 1));
    }
}
