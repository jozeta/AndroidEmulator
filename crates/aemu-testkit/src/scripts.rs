//! Writers for fake `emulator` and `adb` executables (shell scripts on unix,
//! `.cmd` files on Windows).

use std::path::{Path, PathBuf};

/// Writes an executable script `name` (unix: `#!/bin/sh`; Windows: `name.cmd`
/// with `@echo off`) that runs `body`, and returns its path.
pub fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        // Write under a temporary name, then rename into place, so a reader
        // never sees a half-written script. This does NOT prevent ETXTBSY: a
        // child forked by another thread while the file is open for writing
        // inherits that write descriptor (same inode, whatever the name), and
        // an exec of the script fails with "text file busy" until the child
        // execs or exits. Production code spawns the scripts (through
        // `aemu-adb` and `aemu-emulator`), so no helper here can retry; the
        // window is tiny because the file is closed right after writing.
        let p = dir.join(name);
        let tmp = dir.join(format!(".{name}.tmp"));
        let mut f = std::fs::File::create(&tmp).expect("create fake script");
        f.write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
            .expect("write fake script");
        f.sync_all().expect("sync fake script");
        drop(f);
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .expect("make fake script executable");
        std::fs::rename(&tmp, &p).expect("move fake script into place");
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
    // The whole argv goes out in one write, so concurrent fake adbs (the
    // screen poll) never interleave their lines inside a command. The shell's
    // own `printf` builtin writes in pieces (measured with 300 parallel runs),
    // so the text is built first and written by the external `printf`, which
    // buffers it into one `O_APPEND` write (the `x` keeps trailing empty
    // arguments). One write is only guaranteed while the argv is smaller than
    // the stdio buffer (about 4 KiB), which holds for every test here.
    let script = format!(
        "if [ $# -gt 0 ]; then _argv=$(printf '%s\\n' \"$@\"; echo x); /usr/bin/printf '%s' \"${{_argv%x}}\" >> '{}'; fi\n{body}",
        log.display()
    );
    (write_script(dir, "adb", &script), log)
}

/// One answer of [`scripted_adb`]: when the argv (joined with spaces) matches
/// the shell glob `when`, print `stdout`, run `then`, and exit with `exit`.
#[derive(Debug, Clone)]
pub struct AdbRule {
    pub when: String,
    pub stdout: String,
    pub exit: i32,
    pub then: String,
}

impl AdbRule {
    /// A rule that prints `stdout` and exits 0.
    pub fn ok(when: &str, stdout: &str) -> Self {
        Self {
            when: when.to_owned(),
            stdout: stdout.to_owned(),
            exit: 0,
            then: String::new(),
        }
    }

    /// Exit with `code` instead of 0.
    pub fn exit(mut self, code: i32) -> Self {
        self.exit = code;
        self
    }

    /// Run the shell snippet `shell` after printing the output.
    pub fn then(mut self, shell: &str) -> Self {
        self.then = shell.to_owned();
        self
    }
}

/// A fake adb that logs argv like [`fake_adb`], then answers by the first rule
/// whose glob matches `"$*"`. Device-shell arguments arrive single-quoted, so
/// a glob looks like `*"'pm' 'list' 'packages'"*`. No match: exit 0, no output.
/// Returns `(binary, log)`.
#[cfg(unix)]
pub fn scripted_adb(dir: &Path, rules: &[AdbRule]) -> (PathBuf, PathBuf) {
    let mut body = String::from("case \"$*\" in\n");
    for (n, r) in rules.iter().enumerate() {
        let out = dir.join(format!("rule-{n}.out"));
        std::fs::write(&out, &r.stdout).expect("write fake adb output");
        body.push_str(&format!(
            "{})\n  cat '{}'\n  {}\n  exit {};;\n",
            r.when,
            out.display(),
            r.then,
            r.exit
        ));
    }
    body.push_str("esac\nexit 0");
    fake_adb(dir, &body)
}

/// Rules for [`scripted_adb`] that keep a device's global settings
/// (`settings get|put|delete global <key> [value]`) as files in `dir`, one
/// per key: `get` prints the value or `null`, `put` writes it, `delete`
/// removes it. Put them before rules that would match the same calls.
#[cfg(unix)]
pub fn global_settings_rules(dir: &Path) -> Vec<AdbRule> {
    std::fs::create_dir_all(dir).expect("create the settings folder");
    let d = dir.display();
    // `-P <port> -s <serial> shell 'settings' '<op>' 'global' '<key>' ['<value>']`
    let key = r#"k=${9#\'}; k=${k%\'}; case "$k" in ""|*/*|.*) exit 2;; esac"#;
    vec![
        AdbRule::ok("*\"'settings' 'get' 'global' \"*", "").then(&format!(
            r#"{key}; if [ -f '{d}'/"$k" ]; then cat '{d}'/"$k"; echo; else echo null; fi"#
        )),
        AdbRule::ok("*\"'settings' 'put' 'global' \"*", "").then(&format!(
            r#"{key}; [ -f '{d}/.puts-fail' ] && {{ echo "Error: put refused" >&2; exit 1; }}
v=${{10#\'}}; v=${{v%\'}}; printf %s "$v" > '{d}'/"$k""#
        )),
        AdbRule::ok("*\"'settings' 'delete' 'global' \"*", "").then(&format!(
            r#"{key}; [ -f '{d}/.deletes-fail' ] && {{ echo "Error: delete refused" >&2; exit 1; }}
if [ -f '{d}'/"$k" ]; then rm -f '{d}'/"$k"; echo "Deleted 1 rows"; else echo "Deleted 0 rows"; fi"#
        )),
    ]
}

/// A global setting the rules of [`global_settings_rules`] keep in `dir`.
pub fn global_setting(dir: &Path, key: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(key)).ok()
}

/// Sets a global setting for [`global_settings_rules`] (as if the device
/// held it already).
pub fn set_global_setting(dir: &Path, key: &str, value: &str) {
    std::fs::create_dir_all(dir).expect("create the settings folder");
    std::fs::write(dir.join(key), value).expect("write the setting");
}

/// Makes every `settings put global` of [`global_settings_rules`] in `dir`
/// fail (`on`) or work again.
pub fn fail_global_puts(dir: &Path, on: bool) {
    let flag = dir.join(".puts-fail");
    if on {
        std::fs::write(flag, "").expect("write the flag");
    } else {
        let _ = std::fs::remove_file(flag);
    }
}

/// Makes every `settings delete global` of [`global_settings_rules`] in
/// `dir` fail (`on`) or work again.
pub fn fail_global_deletes(dir: &Path, on: bool) {
    let flag = dir.join(".deletes-fail");
    if on {
        std::fs::write(flag, "").expect("write the flag");
    } else {
        let _ = std::fs::remove_file(flag);
    }
}

/// The lines a fake adb logged (empty if it never ran).
pub fn argv(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::fixtures::PM_LIST_PACKAGES_F;
    use std::process::Command;

    #[test]
    fn scripted_adb_answers_by_argv() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path();
        let (adb, log) = scripted_adb(
            dir,
            &[
                AdbRule::ok("*\"'pm' 'list'\"*", PM_LIST_PACKAGES_F),
                AdbRule::ok("*boom*", "").exit(3),
            ],
        );
        let out = Command::new(&adb)
            .args(["-s", "x", "shell", "'pm' 'list' 'packages'"])
            .output()
            .expect("run");
        assert_eq!(String::from_utf8_lossy(&out.stdout), PM_LIST_PACKAGES_F);
        assert_eq!(out.status.code(), Some(0));
        let other = Command::new(&adb).arg("devices").output().expect("run");
        assert!(other.stdout.is_empty());
        assert_eq!(other.status.code(), Some(0));
        let bad = Command::new(&adb).arg("boom").output().expect("run");
        assert_eq!(bad.status.code(), Some(3));
        let lines = argv(&log);
        assert_eq!(lines.len(), 4 + 1 + 1);
        assert_eq!(lines[3], "'pm' 'list' 'packages'");
    }

    #[test]
    fn global_settings_are_kept_per_key() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = tmp.path().join("global");
        let (adb, _log) = scripted_adb(tmp.path(), &global_settings_rules(&store));
        let run = |args: &[&str]| {
            let mut all = vec!["-P", "1", "-s", "emulator-5554", "shell"];
            all.extend_from_slice(args);
            let out = Command::new(&adb).args(&all).output().expect("run");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert_eq!(
            run(&["'settings'", "'get'", "'global'", "'http_proxy'"]),
            "null\n"
        );
        run(&[
            "'settings'",
            "'put'",
            "'global'",
            "'http_proxy'",
            "'10.0.2.2:8080'",
        ]);
        assert_eq!(
            global_setting(&store, "http_proxy").as_deref(),
            Some("10.0.2.2:8080")
        );
        assert_eq!(
            run(&["'settings'", "'get'", "'global'", "'http_proxy'"]),
            "10.0.2.2:8080\n"
        );
        assert_eq!(
            run(&["'settings'", "'delete'", "'global'", "'http_proxy'"]),
            "Deleted 1 rows\n"
        );
        assert_eq!(global_setting(&store, "http_proxy"), None);
        set_global_setting(&store, "http_proxy", "192.168.1.5:3128");
        assert_eq!(
            run(&["'settings'", "'get'", "'global'", "'http_proxy'"]),
            "192.168.1.5:3128\n"
        );
    }

    #[test]
    fn scripted_adb_output_is_verbatim_and_first_match_wins() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path();
        let hostile = "'; echo pwned #\n$(x) `y` \"z\" \\\n";
        let marker = dir.join("then.marker");
        let (adb, _log) = scripted_adb(
            dir,
            &[
                AdbRule::ok("*first*", hostile)
                    .exit(2)
                    .then(&format!("touch '{}'", marker.display())),
                AdbRule::ok("*first*", "second\n"),
            ],
        );
        let out = Command::new(&adb).arg("first").output().expect("run");
        assert_eq!(String::from_utf8_lossy(&out.stdout), hostile);
        assert_eq!(out.status.code(), Some(2));
        assert!(marker.exists(), "then snippet ran");
    }
}
