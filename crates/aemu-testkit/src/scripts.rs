//! Writers for fake `emulator` and `adb` executables (shell scripts on unix,
//! `.cmd` files on Windows).

use std::path::{Path, PathBuf};

/// Writes an executable script `name` (unix: `#!/bin/sh`; Windows: `name.cmd`
/// with `@echo off`) that runs `body`, and returns its path.
pub fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write fake script");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))
            .expect("make fake script executable");
        p
    }
    #[cfg(windows)]
    {
        let p = dir.join(format!("{name}.cmd"));
        std::fs::write(&p, format!("@echo off\r\n{body}\r\n")).expect("write fake script");
        p
    }
}

/// A fake emulator launcher that runs `body`.
pub fn fake_emulator(dir: &Path, body: &str) -> PathBuf {
    write_script(dir, "fake-emulator", body)
}

/// A fake emulator that behaves like the real one towards the app: it reads
/// `-avd`, `-port` and `-grpc` from its arguments, writes a discovery file
/// `<run_dir>/pid_<its pid>.ini` (AVD folder under `$ANDROID_AVD_HOME`, gRPC
/// token `tok`), writes its pid to `<run_dir>/<avd id>.pid`, exits cleanly on
/// SIGTERM, and otherwise runs `after` (for example `sleep 600 & wait`).
#[cfg(unix)]
pub fn discovery_emulator(dir: &Path, run_dir: &Path, after: &str) -> PathBuf {
    discovery_emulator_with(dir, run_dir, "", after)
}

/// [`discovery_emulator`] that runs `before` once the arguments are read
/// (`$ID`, `$CONSOLE` and `$GRPC` are set), before the discovery file is
/// written; for example to exit early on a given port.
#[cfg(unix)]
pub fn discovery_emulator_with(dir: &Path, run_dir: &Path, before: &str, after: &str) -> PathBuf {
    // umask: discovery files that others can write are not trusted.
    let body = r#"umask 077
ID=""; CONSOLE=0; GRPC=0
while [ $# -gt 0 ]; do
  case "$1" in
    -avd) ID="$2"; shift ;;
    -port) CONSOLE="$2"; shift ;;
    -grpc) GRPC="$2"; shift ;;
  esac
  shift
done
@BEFORE@
F="@RUN@/pid_$$.ini"
trap 'rm -f "$F"; exit 0' TERM
echo $$ > "@RUN@/$ID.pid"
printf 'avd.id=%s\navd.dir=%s/%s.avd\nport.serial=%s\nport.adb=%s\ngrpc.port=%s\ngrpc.token=tok\n' "$ID" "$ANDROID_AVD_HOME" "$ID" "$CONSOLE" "$((CONSOLE + 1))" "$GRPC" > "$F.tmp"
mv "$F.tmp" "$F"
@AFTER@"#
        .replace("@RUN@", &run_dir.display().to_string())
        .replace("@BEFORE@", before)
        .replace("@AFTER@", after);
    fake_emulator(dir, &body)
}

/// A fake adb that appends each argument as one line to the returned log file,
/// then runs `body`. Returns `(binary, log)`.
#[cfg(unix)]
pub fn fake_adb(dir: &Path, body: &str) -> (PathBuf, PathBuf) {
    let log = dir.join("adb-argv.log");
    let script = format!(
        "for a in \"$@\"; do printf '%s\\n' \"$a\" >> '{}'; done\n{body}",
        log.display()
    );
    (write_script(dir, "adb", &script), log)
}

/// The lines a fake adb logged (empty if it never ran).
pub fn argv(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}
