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

/// How the fake adb turns a `shell`, `exec-out` or `exec-in` call into the
/// words the device's command runs with, as Google's adb 37 and a device
/// `sh` do.
///
/// adb joins the arguments after the service name with spaces and the device
/// shell re-parses that line. adb 37 (platform-tools 37.0.3) passes the
/// first argument as it is but single-quotes every later one itself for
/// `exec-out` and `exec-in` (`'` becomes `'\''`; adb builds both `exec:`
/// services in one place); `shell` joins them as they are. The awk
/// program builds that line from its operands (`ENVIRON["SVC"]` names the
/// service) and splits it like a shell would, but never expands anything:
/// unquoted shell syntax (`;`, `|`, `$`, a backquote, globs, ...) or an
/// unterminated quote stops the fake with exit 98, because on a device it
/// would run as code. Prints the line, `\036`, the words (each ended by
/// `\037`), then `x`.
#[cfg(unix)]
const DEVICE_WORDS_AWK: &str = r#"
function q(s,   i, c, o) {
  o = "'"
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "'") o = o "'\\''"; else o = o c
  }
  return o "'"
}
function bad(why, s) {
  printf "fake adb: %s in the device command line: %s\n", why, s > "/dev/stderr"
  exit 98
}
BEGIN {
  SEP = sprintf("%c", 31)
  line = ARGV[1]
  for (i = 2; i < ARGC; i++) {
    if (ENVIRON["SVC"] == "exec-out" || ENVIRON["SVC"] == "exec-in") line = line " " q(ARGV[i])
    else line = line " " ARGV[i]
  }
  out = ""; w = ""; inw = 0; st = 0
  n = length(line)
  for (i = 1; i <= n; i++) {
    c = substr(line, i, 1)
    if (st == 1) { if (c == "'") st = 0; else w = w c; continue }
    if (st == 2) {
      if (c == "\"") { st = 0; continue }
      if (c == "\\") {
        d = substr(line, i + 1, 1)
        if (d == "$" || d == "`" || d == "\"" || d == "\\") { w = w d; i++; continue }
        w = w c; continue
      }
      if (c == "$" || c == "`") bad("an expansion", line)
      w = w c; continue
    }
    if (c == " " || c == "\t" || c == "\n") {
      if (inw) { out = out w SEP; w = ""; inw = 0 }
      continue
    }
    if (c == "'") { inw = 1; st = 1; continue }
    if (c == "\"") { inw = 1; st = 2; continue }
    if (c == "\\") { i++; w = w substr(line, i, 1); inw = 1; continue }
    if (index(";&|<>()$`*?[#~", c) > 0) bad("unquoted shell syntax", line)
    w = w c; inw = 1
  }
  if (st != 0) bad("an unterminated quote", line)
  if (inw) out = out w SEP
  printf "%s%c%sx", line, 30, out
  exit 0
}
"#;

/// The part of the fake adb script that runs before its body: for
/// `shell <args>`, `exec-out <args>` and `exec-in <args>` it replaces the device arguments in
/// `$@` with the words the device's command would get (see
/// [`DEVICE_WORDS_AWK`]), and sets `_match` to the argv as one line with the
/// device command line in place of those arguments (what rules match on).
/// A device `sh` given anything but `-c` as its first argument fails as on a
/// real device (`sh: '-c': No such file or directory`): on `exec-out` and
/// `exec-in` the message is the output and adb exits 0, on `shell` it goes to
/// stderr with exit 127. `_svc` names the service (unset for other calls).
#[cfg(unix)]
fn device_shell_prelude() -> String {
    let awk = DEVICE_WORDS_AWK.replace('\'', r"'\''");
    format!(
        r#"_match="$*"
_US=$(printf '\037'); _RS=$(printf '\036')
_pre=""; _k=0
while [ $# -gt 1 ]; do
  case "$1" in -P|-s|-H|-L) _pre="$_pre$1$_US$2$_US"; _k=$((_k + 2)); shift 2 ;; *) break ;; esac
done
case "$1" in
shell|exec-out|exec-in)
  _svc=$1; _pre="$_pre$1$_US"; _k=$((_k + 1)); shift
  if [ "$_svc" = shell ]; then
    while [ $# -gt 0 ]; do
      case "$1" in
        -t|-T|-n|-x) _pre="$_pre$1$_US"; _k=$((_k + 1)); shift ;;
        -e) _pre="$_pre$1$_US$2$_US"; _k=$((_k + 2)); shift 2 ;;
        *) break ;;
      esac
    done
  fi
  if [ $# -gt 0 ]; then
    _w=$(SVC=$_svc awk -- '{awk}' "$@") || exit 98
    _w=${{_w%x}}
    _match=$(printf '%s' "$_pre" | tr '\037' ' ')${{_w%%"$_RS"*}}
    _w=${{_w#*"$_RS"}}
    set -f; IFS=$_US; set -- $_pre$_w; unset IFS; set +f
    eval "_d1=\${{$((_k + 1))-}}; _d2=\${{$((_k + 2))-}}"
    if [ "$_d1" = sh ] && [ $# -ge $((_k + 2)) ] && [ "$_d2" != -c ]; then
      if [ "$_svc" != shell ]; then printf 'sh: %s: No such file or directory\n' "$_d2"; exit 0; fi
      printf 'sh: %s: No such file or directory\n' "$_d2" >&2; exit 127
    fi
  fi ;;
esac
"#
    )
}

/// A fake adb that appends each argument as one line to the returned log file,
/// then runs `body`. Returns `(binary, log)`.
///
/// For `shell`, `exec-out` and `exec-in` it behaves like Google's adb 37 with a real
/// device (see [`device_shell_prelude`]): `body` sees the device command's
/// words in `$@` after the service name (quotes removed by the "device
/// shell"), and `$_match` holds the argv as one line with the device command
/// line in place of those arguments. The log keeps the argv adb was given.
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
        "if [ $# -gt 0 ]; then _argv=$(printf '%s\\n' \"$@\"; echo x); /usr/bin/printf '%s' \"${{_argv%x}}\" >> '{}'; fi\n{}{body}",
        log.display(),
        device_shell_prelude()
    );
    (write_script(dir, "adb", &script), log)
}

/// [`fake_adb`] that also keeps what an `exec-in` call got on its stdin:
/// the bytes of the last such call are in the returned file (absent until
/// one ran), read to the end before `body` runs. Returns
/// `(binary, argv log, stdin file)`.
#[cfg(unix)]
pub fn fake_adb_recording_stdin(dir: &Path, body: &str) -> (PathBuf, PathBuf, PathBuf) {
    let stdin = dir.join("adb-stdin.bin");
    let body = format!(
        "if [ \"${{_svc-}}\" = exec-in ]; then cat > '{}.tmp' && mv '{}.tmp' '{}'; fi\n{body}",
        stdin.display(),
        stdin.display(),
        stdin.display()
    );
    let (bin, log) = fake_adb(dir, &body);
    (bin, log, stdin)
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
/// whose glob matches the argv joined with spaces, with a `shell` or
/// `exec-out` device command line as the device gets it (see [`fake_adb`]).
/// Our device arguments are single-quoted, so a glob looks like
/// `*"'pm' 'list' 'packages'"*`; `then` snippets see the device's words
/// (quotes removed) in `$@`. No match: exit 0, no output.
/// Returns `(binary, log)`.
#[cfg(unix)]
pub fn scripted_adb(dir: &Path, rules: &[AdbRule]) -> (PathBuf, PathBuf) {
    scripted_adb_with(dir, rules, "")
}

/// [`scripted_adb`] that behaves like the real adb for `exec-out`: it carries
/// no exit status, so every `exec-out` call exits 0 whatever the device
/// command (or a rule's `exit`) said. Use it to test that a caller never
/// reads meaning into `exec-out`'s exit code.
#[cfg(unix)]
pub fn scripted_adb_real_exec_out(dir: &Path, rules: &[AdbRule]) -> (PathBuf, PathBuf) {
    scripted_adb_with(
        dir,
        rules,
        "if [ \"${_svc-}\" = exec-out ]; then trap 'exit 0' EXIT; fi\n",
    )
}

#[cfg(unix)]
fn scripted_adb_with(dir: &Path, rules: &[AdbRule], prelude: &str) -> (PathBuf, PathBuf) {
    let mut body = format!("{prelude}case \"$_match\" in\n");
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
    // `-P <port> -s <serial> shell settings <op> global <key> [<value>]` (the
    // device's words: the quote strips below change nothing then)
    let key = r#"k=${9#\'}; k=${k%\'}; case "$k" in ""|*/*|.*) exit 2;; esac"#;
    vec![
        AdbRule::ok("*\"'settings' 'get' 'global' \"*", "").then(&format!(
            r#"{key}; if [ -f '{d}'/"$k" ]; then cat '{d}'/"$k"; echo; else echo null; fi"#
        )),
        AdbRule::ok("*\"'settings' 'put' 'global' \"*", "").then(&format!(
            r#"{key}; [ -f '{d}/.puts-fail' ] && {{ echo "Error: put refused" >&2; exit 1; }}
if [ -f '{d}/.puts-hold' ]; then : > '{d}/.puts-held'; while [ -f '{d}/.puts-hold' ]; do sleep 0.05; done; fi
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

/// Holds every `settings put global` of [`global_settings_rules`] in `dir`
/// before it writes (`on`) until it is released; [`global_put_held`] says
/// when one is waiting.
pub fn hold_global_puts(dir: &Path, on: bool) {
    let flag = dir.join(".puts-hold");
    if on {
        std::fs::write(flag, "").expect("write the flag");
    } else {
        let _ = std::fs::remove_file(flag);
    }
}

/// Whether a `settings put global` reached the hold of [`hold_global_puts`].
pub fn global_put_held(dir: &Path) -> bool {
    dir.join(".puts-held").exists()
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

/// What `am get-inactive <package>` prints for an app in App Standby (for a
/// [`scripted_adb`] rule).
pub const AM_GET_INACTIVE_IDLE: &str = "Idle=true\n";

/// What `am get-inactive <package>` prints for an active app.
pub const AM_GET_INACTIVE_ACTIVE: &str = "Idle=false\n";

/// `dumpsys package com.a` on an Android 11 (API 30) image for an
/// installed app at version 50 with one signer (for a [`scripted_adb`]
/// rule). Written after the field order of AOSP `PackageManagerService`'s
/// `dumpPackageLPr` at android-11; not captured from a device.
pub const DUMPSYS_PACKAGE_API30: &str = "\
Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.MAIN:
        7d1e2f0 com.a/.MainActivity filter 3a4b5c6
Key Set Manager:
  [com.a]
      Signing KeySets: 52
Packages:
  Package [com.a] (6c1d2e3):
    userId=10150
    pkg=Package{8b7a6c5 com.a}
    codePath=/data/app/~~Zm9v==/com.a-QmFy==
    resourcePath=/data/app/~~Zm9v==/com.a-QmFy==
    legacyNativeLibraryDir=/data/app/~~Zm9v==/com.a-QmFy==/lib
    primaryCpuAbi=null
    secondaryCpuAbi=null
    versionCode=50 minSdk=24 targetSdk=30
    versionName=5.0
    splits=[base]
    apkSigningVersion=2
    applicationInfo=ApplicationInfo{4e5f6a7 com.a}
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE_VIA_SDK_VERSION ]
    forceQueryable=false
    queriesPackages=[]
    dataDir=/data/user/0/com.a
    supportsScreens=[small, medium, large, xlarge, resizeable, anyDensity]
    timeStamp=2026-12-20 10:00:01
    firstInstallTime=2026-12-20 10:00:02
    lastUpdateTime=2026-12-20 10:00:02
    signatures=PackageSignatures{1a2b3c4 version:2, signatures:[3e8f1a2b], past signatures:[]}
    installPermissionsFixed=true
    pkgFlags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    User 0: ceDataInode=8812 installed=true hidden=false suspended=false distractionFlags=0 stopped=false notLaunched=false enabled=0 instant=false virtual=false
";

/// `dumpsys package com.a` on an Android 14 (API 34) image: version 7,
/// signed with v3 and a rotated key (one past signer). Written after the
/// field order at android-14; not captured from a device.
pub const DUMPSYS_PACKAGE_API34: &str = "\
Packages:
  Package [com.a] (2f3e4d5):
    appId=10180
    pkg=Package{9c8b7a6 com.a}
    codePath=/data/app/~~YWJj==/com.a-ZGVm==
    resourcePath=/data/app/~~YWJj==/com.a-ZGVm==
    legacyNativeLibraryDir=/data/app/~~YWJj==/com.a-ZGVm==/lib
    extractNativeLibs=false
    primaryCpuAbi=arm64-v8a
    secondaryCpuAbi=null
    cpuAbiOverride=null
    versionCode=7 minSdk=26 targetSdk=34
    minExtensionVersions=[]
    versionName=1.0.7
    usesNonSdkApi=false
    splits=[base, config.arm64_v8a]
    apkSigningVersion=3
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE_VIA_SDK_VERSION ]
    forceQueryable=false
    queriesPackages=[]
    dataDir=/data/user/0/com.a
    supportsScreens=[small, medium, large, xlarge, resizeable, anyDensity]
    timeStamp=2026-12-21 08:30:11
    lastUpdateTime=2026-12-21 08:30:12
    firstInstallTime=2026-12-21 08:30:12
    installerPackageName=null
    signatures=PackageSignatures{5d6e7f8 version:3, signatures:[a1b2c3d4], past signatures:[9e8d7c6b flags: 2, a1b2c3d4 flags: 23]}
    installPermissionsFixed=true
    pkgFlags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ]
    User 0: ceDataInode=9934 installed=true hidden=false suspended=false distractionFlags=0 stopped=false notLaunched=false enabled=0 instant=false virtual=false
Hidden system packages:
  Package [com.a] (0a1b2c3):
    versionCode=1 minSdk=26 targetSdk=34
";

/// `dumpsys package com.a` on an Android 16 (API 36) image: version
/// 120000, two signers. Written after the field order at android-16; not
/// captured from a device.
pub const DUMPSYS_PACKAGE_API36: &str = "\
Domain verification status:
  com.a:
    ID: 4f2c1e0a-0000-4000-8000-000000000001
    Signatures: [AB:CD:EF]
Packages:
  Package [com.a] (7e8f9a0):
    appId=10210
    pkg=Package{1b2c3d4 com.a}
    codePath=/data/app/~~cXJz==/com.a-dHV2==
    resourcePath=/data/app/~~cXJz==/com.a-dHV2==
    legacyNativeLibraryDir=/data/app/~~cXJz==/com.a-dHV2==/lib
    extractNativeLibs=false
    primaryCpuAbi=arm64-v8a
    secondaryCpuAbi=null
    cpuAbiOverride=null
    versionCode=120000 minSdk=28 targetSdk=36
    minExtensionVersions=[]
    versionName=12.0
    usesNonSdkApi=false
    splits=[base]
    apkSigningVersion=3
    flags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE_VIA_SDK_VERSION ]
    forceQueryable=false
    queriesPackages=[]
    dataDir=/data/user/0/com.a
    supportsScreens=[small, medium, large, xlarge, resizeable, anyDensity]
    timeStamp=2026-12-22 07:00:01
    lastUpdateTime=2026-12-22 07:00:02
    firstInstallTime=2026-12-22 07:00:02
    installerPackageName=null
    signatures=PackageSignatures{2c3d4e5 version:3, signatures:[0f1e2d3c, 4b5a6978], past signatures:[]}
    installPermissionsFixed=true
    pkgFlags=[ HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    User 0: ceDataInode=10021 installed=true hidden=false suspended=false distractionFlags=0 stopped=false notLaunched=false enabled=0 instant=false virtual=false
";

/// The `insert`, `update`, `delete` and `read` parts of the usage text
/// `content` prints with no arguments, as AOSP's `Content.java` has it from
/// Android 11 (API 30, tag android-11.0.0_r48) to today's main branch (the
/// same text and parser in both; read 2026-12-22). Two quirks of the
/// parser the usage doesn't say: `update` needs at least one `--bind`
/// (its example has one), and `delete` refuses `--bind` ("Unsupported
/// argument"). A binding splits on unescaped `:`, `\` escaping the next
/// character, into exactly three parts.
pub const CONTENT_USAGE: &str = r#"usage: adb shell content insert --uri <URI> [--user <USER_ID>] --bind <BINDING> [--bind <BINDING>...] [--extra <BINDING>...]
  <URI> a content provider URI.
  <BINDING> binds a typed value to a column and is formatted:
  <COLUMN_NAME>:<TYPE>:<COLUMN_VALUE> where:
  <TYPE> specifies data type such as:
  b - boolean, s - string, i - integer, l - long, f - float, d - double, n - null
  Note: Omit the value for passing an empty string, e.g column:s:
  Example:
  # Add "new_setting" secure setting with value "new_value".
  adb shell content insert --uri content://settings/secure --bind name:s:new_setting --bind value:s:new_value

usage: adb shell content update --uri <URI> [--user <USER_ID>] [--where <WHERE>] [--extra <BINDING>...]
  <WHERE> is a SQL style where clause in quotes (You have to escape single quotes - see example below).
  Example:
  # Change "new_setting" secure setting to "newer_value".
  adb shell content update --uri content://settings/secure --bind value:s:newer_value --where "name='new_setting'"

usage: adb shell content delete --uri <URI> [--user <USER_ID>] --bind <BINDING> [--bind <BINDING>...] [--where <WHERE>] [--extra <BINDING>...]
  Example:
  # Remove "new_setting" secure setting.
  adb shell content delete --uri content://settings/secure --where "name='new_setting'"

usage: adb shell content read --uri <URI> [--user <USER_ID>]
  Example:
  adb shell 'content read --uri content://settings/system/ringtone_cache' > host.ogg
"#;

/// What `pm get-app-links <package>` prints on an Android 12 (API 31)
/// image (for a [`scripted_adb`] rule).
pub const PM_GET_APP_LINKS_API31: &str = "  com.example.links:
    ID: 7c3e1d52-1f0a-4c6b-9a8e-2b5d4f6a0c11
    Signatures: [5A:1F:0C:88:9B:42:7E:D3:61:AF:20:4C:95:E8:3B:07:D6:12:C4:7A:B9:0E:53:F1:28:6D:A4:1C:E7:39:80:BB]
    Domain verification state:
      links.example.com: verified
      www.links.example.com: 1024
";

/// What `pm get-app-links <package>` prints on an Android 16 (API 36)
/// image: a block per state, the user section after it.
pub const PM_GET_APP_LINKS_API36: &str = "  com.example.links:
    ID: 7c3e1d52-1f0a-4c6b-9a8e-2b5d4f6a0c11
    Signatures: [5A:1F:0C:88:9B:42:7E:D3:61:AF:20:4C:95:E8:3B:07:D6:12:C4:7A:B9:0E:53:F1:28:6D:A4:1C:E7:39:80:BB]
    Domain verification state:
      links.example.com: verified
      old.example.com: legacy_failure
      new.example.com: none
    User 0:
      Verification link handling allowed: true
      Selection state:
        Disabled:
          old.example.com
";

/// What `dumpsys window windows` prints on an Android 11 (API 30) image,
/// cut to four windows: the keyboard, an app's overlay
/// (`TYPE_APPLICATION_OVERLAY`), a login screen with `FLAG_SECURE`, and a
/// block that doesn't parse. Written from AOSP's
/// `WindowManager.LayoutParams.toString` and `WindowState.dump` at
/// android-11.0.0_r48 (types and flags named by `ViewDebug`); no API 30
/// image was reachable to capture it (M7 Task 25's probe).
pub const DUMPSYS_WINDOW_API30: &str = "WINDOW MANAGER WINDOWS (dumpsys window windows)
  Window #0 Window{9a1c2f1 u0 InputMethod}:
    mDisplayId=0 stackId=0 mSession=Session{4b8e0a3 1234:u0a10120} mClient=android.os.BinderProxy@6f0e1d8
    mOwnerUid=10120 mShowForAllUsers=false package=com.android.inputmethod.latin appop=NONE
    mAttrs={(0,0)(fillxwrap) gr=BOTTOM CENTER_VERTICAL sim={adjust=pan} ty=INPUT_METHOD fmt=TRANSPARENT wanim=0x1030056
      fl=NOT_FOCUSABLE LAYOUT_IN_SCREEN SPLIT_TOUCH HARDWARE_ACCELERATED DRAWS_SYSTEM_BAR_BACKGROUNDS
      pfl=WILL_NOT_REPLACE_ON_RELAUNCH
      fitTypes=STATUS_BARS NAVIGATION_BARS
      fitSides=LEFT RIGHT BOTTOM}
    Requested w=1080 h=1132 mLayoutSeq=58
    mHasSurface=false isReadyForDisplay()=false mWindowRemovalAllowed=false
  Window #1 Window{3e5d7a2 u0 com.example.overlay}:
    mDisplayId=0 stackId=0 mSession=Session{77d1a20 4021:u0a10150} mClient=android.os.BinderProxy@1c2b3a4
    mOwnerUid=10150 mShowForAllUsers=false package=com.example.overlay appop=SYSTEM_ALERT_WINDOW
    mAttrs={(0,0)(wrapxwrap) gr=TOP START CENTER sim={adjust=pan} ty=APPLICATION_OVERLAY fmt=TRANSLUCENT
      fl=NOT_FOCUSABLE LAYOUT_NO_LIMITS HARDWARE_ACCELERATED}
    Requested w=400 h=200 mLayoutSeq=60
  Window #2 Window{b0e14c9 u0 com.example.bank/com.example.bank.LoginActivity}:
    mDisplayId=0 stackId=12 mSession=Session{a9e0c11 4077:u0a10151} mClient=android.os.BinderProxy@55e6f70
    mOwnerUid=10151 mShowForAllUsers=false package=com.example.bank appop=NONE
    mAttrs={(0,0)(fillxfill) sim={adjust=resize forwardNavigation} ty=BASE_APPLICATION wanim=0x10302fe
      fl=LAYOUT_IN_SCREEN LAYOUT_INSET_DECOR SECURE SPLIT_TOUCH HARDWARE_ACCELERATED DRAWS_SYSTEM_BAR_BACKGROUNDS
      pfl=FORCE_DRAW_STATUS_BAR_BACKGROUND
      fitTypes=STATUS_BARS NAVIGATION_BARS
      fitSides=LEFT TOP RIGHT BOTTOM}
    Requested w=1080 h=2400 mLayoutSeq=61
  Window #3 Window{c4d2e10 u0 Something}:
    mDisplayId=0 stackId=0 mSession=Session{1d2e3f4 4100:u0a10160} mClient=android.os.BinderProxy@2a3b4c5
    mOwnerUid=10160 mShowForAllUsers=false appop=NONE
    mAttrs={(0,0)(fillxfill) fmt=TRANSLUCENT
  mGlobalConfiguration={1.0 ?mcc?mnc [en_US] ldltr sw411dp w411dp h842dp 420dpi nrml long port finger -keyb/v/h -nav/h winConfig={ mBounds=Rect(0, 0 - 1080, 2400)} s.6}
  mHasPermanentDpad=false
  mTopFocusedDisplayId=0
  mCurrentFocus=Window{b0e14c9 u0 com.example.bank/com.example.bank.LoginActivity}
";

/// What `dumpsys window windows` prints on an Android 14 (API 34) image,
/// cut to three windows: the status bar, a secure app window and an overlay
/// named by its full type. Written from AOSP's `LayoutParams.toString` at
/// android-14.0.0_r1 (no API 34 image was reachable; see
/// [`DUMPSYS_WINDOW_API30`]).
pub const DUMPSYS_WINDOW_API34: &str = "WINDOW MANAGER WINDOWS (dumpsys window windows)
  Window #0 Window{e1f2a3b u0 StatusBar}:
    mDisplayId=0 rootTaskId=1 mSession=Session{3c4d5e6 1488:u0a10104} mClient=android.os.BinderProxy@8a9b0c1
    mOwnerUid=10104 showForAllUsers=true package=com.android.systemui appop=NONE
    mAttrs={(0,0)(fillx136) gr=TOP CENTER_VERTICAL sim={adjust=pan} layoutInDisplayCutoutMode=always ty=STATUS_BAR fmt=TRANSLUCENT
      fl=NOT_FOCUSABLE SPLIT_TOUCH HARDWARE_ACCELERATED DRAWS_SYSTEM_BAR_BACKGROUNDS
      pfl=COLOR_SPACE_AGNOSTIC USE_BLAST FIT_INSETS_CONTROLLED
      bhv=DEFAULT
      fitTypes=0
      frameRateBoostOnTouch=true}
    Requested w=1080 h=136 mLayoutSeq=113
  Window #1 Window{5d6e7f8 u0 com.example.notes/com.example.notes.VaultActivity}:
    mDisplayId=0 rootTaskId=27 mSession=Session{9f0a1b2 6120:u0a10188} mClient=android.os.BinderProxy@2c3d4e5
    mOwnerUid=10188 showForAllUsers=false package=com.example.notes appop=NONE
    mAttrs={(0,0)(fillxfill) sim={adjust=resize forwardNavigation} ty=BASE_APPLICATION fmt=TRANSPARENT wanim=0x10302fe
      fl=LAYOUT_IN_SCREEN LAYOUT_INSET_DECOR SECURE SPLIT_TOUCH HARDWARE_ACCELERATED DRAWS_SYSTEM_BAR_BACKGROUNDS
      pfl=USE_BLAST FIT_INSETS_CONTROLLED
      bhv=DEFAULT
      fitTypes=STATUS_BARS NAVIGATION_BARS CAPTION_BAR
      frameRateBoostOnTouch=true}
    Requested w=1080 h=2400 mLayoutSeq=118
  Window #2 Window{0a1b2c3 u0 com.example.bubble}:
    mDisplayId=0 rootTaskId=1 mSession=Session{6e7f8a9 6311:u0a10190} mClient=android.os.BinderProxy@4f5a6b7
    mOwnerUid=10190 showForAllUsers=false package=com.example.bubble appop=SYSTEM_ALERT_WINDOW
    mAttrs={(0,240)(180x180) gr=TOP START sim={adjust=pan} ty=TYPE_APPLICATION_OVERLAY fmt=TRANSLUCENT
      fl=NOT_FOCUSABLE LAYOUT_NO_LIMITS HARDWARE_ACCELERATED
      pfl=USE_BLAST
      bhv=DEFAULT
      fitTypes=STATUS_BARS NAVIGATION_BARS CAPTION_BAR}
    Requested w=180 h=180 mLayoutSeq=119
  mGlobalConfiguration={1.0 ?mcc0mnc [en_US] ldltr sw411dp w411dp h890dp 420dpi nrml long port finger -keyb/v/h -nav/h winConfig={ mBounds=Rect(0, 0 - 1080, 2400)} s.12}
  mHasPermanentDpad=false
";

/// What `dumpsys window windows` prints on an Android 16 (API 36) image,
/// cut to three windows: a wallpaper with flags 0 (no `fl=` line), a secure
/// window and the navigation bar. Written from AOSP's `LayoutParams.toString`
/// at android-16.0.0_r1 (no API 36 image was reachable; see
/// [`DUMPSYS_WINDOW_API30`]).
pub const DUMPSYS_WINDOW_API36: &str = "WINDOW MANAGER WINDOWS (dumpsys window windows)
  Window #0 Window{7a8b9c0 u0 com.android.systemui.wallpapers.ImageWallpaper}:
    mDisplayId=0 rootTaskId=1 mSession=Session{1d2e3f4 1502:u0a10104} mClient=android.os.BinderProxy@0b1c2d3
    mOwnerUid=10104 showForAllUsers=true package=com.android.systemui appop=NONE
    mAttrs={(0,0)(2520x2520) gr=TOP START CENTER sim={adjust=pan} ty=WALLPAPER fmt=RGBX_8888 wanim=0x10302f9
      pfl=USE_BLAST}
    Requested w=2520 h=2520 mLayoutSeq=31
    mHasSurface=true isReadyForDisplay()=true mWindowRemovalAllowed=false
  Window #1 Window{4e5f6a7 u0 com.example.wallet/com.example.wallet.PinActivity}:
    mDisplayId=0 rootTaskId=41 mSession=Session{8b9c0d1 7344:u0a10211} mClient=android.os.BinderProxy@3e4f5a6
    mOwnerUid=10211 showForAllUsers=false package=com.example.wallet appop=NONE
    mAttrs={(0,0)(fillxfill) sim={adjust=resize forwardNavigation} layoutInDisplayCutoutMode=always ty=BASE_APPLICATION fmt=TRANSPARENT wanim=0x10302fe
      fl=LAYOUT_IN_SCREEN LAYOUT_INSET_DECOR SECURE SPLIT_TOUCH HARDWARE_ACCELERATED DRAWS_SYSTEM_BAR_BACKGROUNDS
      pfl=USE_BLAST FIT_INSETS_CONTROLLED EDGE_TO_EDGE_ENFORCED
      bhv=DEFAULT
      fitTypes=STATUS_BARS NAVIGATION_BARS CAPTION_BAR
      frameRateBoostOnTouch=true
      dvrrWindowFrameRateHint=true}
    Requested w=1080 h=2400 mLayoutSeq=36
    mHasSurface=true isReadyForDisplay()=true mWindowRemovalAllowed=false
  Window #2 Window{2b3c4d5 u0 NavigationBar0}:
    mDisplayId=0 rootTaskId=1 mSession=Session{1d2e3f4 1502:u0a10104} mClient=android.os.BinderProxy@6a7b8c9
    mOwnerUid=10104 showForAllUsers=true package=com.android.systemui appop=NONE
    mAttrs={(0,0)(fillx63) gr=BOTTOM CENTER_VERTICAL sim={adjust=pan} ty=NAVIGATION_BAR fmt=TRANSLUCENT
      fl=NOT_FOCUSABLE NOT_TOUCH_MODAL TOUCHABLE_WHEN_WAKING WATCH_OUTSIDE_TOUCH SPLIT_TOUCH HARDWARE_ACCELERATED FLAG_SLIPPERY
      pfl=COLOR_SPACE_AGNOSTIC USE_BLAST FIT_INSETS_CONTROLLED
      bhv=DEFAULT
      fitTypes=0}
    Requested w=1080 h=63 mLayoutSeq=36
  mGlobalConfiguration={1.0 ?mcc0mnc [en_US] ldltr sw411dp w411dp h914dp 420dpi nrml long port finger -keyb/v/h -nav/h winConfig={ mBounds=Rect(0, 0 - 1080, 2400)} s.3}
";

/// `uiautomator dump`'s file for a login screen (its shape from Android 11
/// to 16), as our dump script prints it (the XML only): a title, a user
/// name field, a password field holding a typed password, and a disabled
/// Sign in button.
pub const UIAUTOMATOR_DUMP_LOGIN: &str = r#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation="0"><node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.example.bank" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[0,0][1080,2400]"><node index="0" text="Sign in &amp; pay" resource-id="com.example.bank:id/title" class="android.widget.TextView" package="com.example.bank" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[64,300][1016,420]" /><node index="1" text="alice" resource-id="com.example.bank:id/user" class="android.widget.EditText" package="com.example.bank" content-desc="User name" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="true" password="false" selected="false" bounds="[64,500][1016,640]" /><node index="2" text="hunter2-s3cret" resource-id="com.example.bank:id/password" class="android.widget.EditText" package="com.example.bank" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="true" scrollable="false" long-clickable="true" password="true" selected="false" bounds="[64,680][1016,820]" /><node index="3" text="Sign in" resource-id="com.example.bank:id/go" class="android.widget.Button" package="com.example.bank" content-desc="" checkable="false" checked="false" clickable="true" enabled="false" focusable="true" focused="false" scrollable="true" long-clickable="false" password="false" selected="false" bounds="[64,900][1016,1040]" /></node></hierarchy>"#;

/// What our dump script prints when `uiautomator` couldn't dump (the
/// screen kept changing).
pub const UIAUTOMATOR_FAIL_IDLE: &str = "aemu-ui-fail:ERROR: could not get idle state.\n";

/// The lines a fake adb logged (empty if it never ran).
pub fn argv(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// [`argv`], with each `shell`, `exec-out` or `exec-in` command line (one argv entry
/// of single-quoted words, as `aemu-adb` sends it) split back into its
/// quoted words, so a test can check the words one by one: the lines are
/// those of a log where every quoted word was its own argv entry. A
/// command line that isn't made of quoted words only is kept as it is.
/// Every call must start with `-P` (as `aemu-adb` calls adb).
pub fn argv_words(log: &Path) -> Vec<String> {
    let lines = argv(log);
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let l = &lines[i];
        out.push(l.clone());
        i += 1;
        if l != "shell" && l != "exec-out" && l != "exec-in" {
            continue;
        }
        let end = lines[i..]
            .iter()
            .position(|x| x == "-P")
            .map_or(lines.len(), |n| i + n);
        if end == i {
            continue;
        }
        let line = lines[i..end].join("\n");
        match quoted_words(&line) {
            Some(words) => out.extend(words.join("\n").split('\n').map(str::to_owned)),
            None => out.extend(lines[i..end].iter().cloned()),
        }
        i = end;
    }
    out
}

/// Splits `'a' 'it'\''s'` into `'a'` and `'it'\''s'`; `None` unless the
/// text is quoted words joined by single spaces.
fn quoted_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut rest = line;
    loop {
        let mut word = String::from("'");
        rest = rest.strip_prefix('\'')?;
        loop {
            let close = rest.find('\'')?;
            word.push_str(&rest[..close]);
            rest = &rest[close + 1..];
            if let Some(r) = rest.strip_prefix("\\''") {
                word.push_str("'\\''");
                rest = r;
            } else {
                break;
            }
        }
        word.push('\'');
        words.push(word);
        if rest.is_empty() {
            return Some(words);
        }
        rest = rest.strip_prefix(' ')?;
    }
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

    /// Runs the fake adb with `args` and a body that prints each word after
    /// the service name, NUL-ended. Returns (words, stderr, exit code).
    fn device_words(args: &[&str]) -> (Vec<String>, String, Option<i32>) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _log) = fake_adb(
            tmp.path(),
            r#"while [ $# -gt 0 ]; do s=$1; shift; case "$s" in shell|exec-out) break;; esac; done
printf '%s\000' "$@""#,
        );
        let out = Command::new(&adb).args(args).output().expect("run");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut words: Vec<String> = text.split('\0').map(str::to_owned).collect();
        words.pop();
        (
            words,
            String::from_utf8_lossy(&out.stderr).into_owned(),
            out.status.code(),
        )
    }

    const TRICKY: [&str; 7] = [
        "a b;c",
        "it's",
        "$(id) `x` $HOME",
        "l1\nl2\n",
        "",
        "\"q\"",
        "*",
    ];

    fn quote(a: &str) -> String {
        format!("'{}'", a.replace('\'', r"'\''"))
    }

    #[test]
    fn one_quoted_line_reaches_the_device_as_its_words() {
        let line: Vec<String> = TRICKY.iter().map(|a| quote(a)).collect();
        let line = line.join(" ");
        for svc in ["exec-out", "shell"] {
            let (words, err, code) = device_words(&["-P", "1", "-s", "e-1", svc, &line]);
            assert_eq!(words, TRICKY, "{svc}: {err}");
            assert_eq!(code, Some(0));
        }
    }

    #[test]
    fn exec_out_quotes_later_arguments_again_like_adb_37() {
        // As on the owner's device: `adb exec-out "'echo'" "'hi there'"`
        // prints `'hi there'`, and `adb exec-out echo "a;b"` prints `a;b`.
        let (words, _, _) = device_words(&["-s", "e-1", "exec-out", "'echo'", "'hi there'"]);
        assert_eq!(words, ["echo", "'hi there'"]);
        let (words, _, _) = device_words(&["-s", "e-1", "exec-out", "echo", "a;b"]);
        assert_eq!(words, ["echo", "a;b"]);
        // `shell` joins its arguments as they are.
        let (words, _, _) = device_words(&["-s", "e-1", "shell", "'echo'", "'x'"]);
        assert_eq!(words, ["echo", "x"]);
    }

    #[test]
    fn argv_words_splits_device_command_lines() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, log) = fake_adb(tmp.path(), "");
        let run = |args: &[&str]| {
            Command::new(&adb).args(args).output().expect("run");
        };
        run(&[
            "-P",
            "1",
            "-s",
            "e",
            "exec-out",
            "'sh' '-c' 'a\nb' 'it'\\''s'",
        ]);
        run(&["-P", "1", "push", "x y", "/z"]);
        run(&["-P", "1", "-s", "e", "shell", "'id'"]);
        assert_eq!(
            argv_words(&log),
            [
                "-P",
                "1",
                "-s",
                "e",
                "exec-out",
                "'sh'",
                "'-c'",
                "'a",
                "b'",
                "'it'\\''s'",
                "-P",
                "1",
                "push",
                "x y",
                "/z",
                "-P",
                "1",
                "-s",
                "e",
                "shell",
                "'id'"
            ]
        );
        assert_eq!(quoted_words("'a' b"), None);
        assert_eq!(quoted_words("''"), Some(vec!["''".to_owned()]));
    }

    #[test]
    fn a_device_sh_refuses_a_quoted_option() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (adb, _log) = scripted_adb(tmp.path(), &[AdbRule::ok("*", "ran\n")]);
        let run = |args: &[&str]| Command::new(&adb).args(args).output().expect("run");
        let twice = run(&["-s", "e-1", "exec-out", "'sh'", "'-c'", "'echo hi'"]);
        assert_eq!(
            String::from_utf8_lossy(&twice.stdout),
            "sh: '-c': No such file or directory\n"
        );
        assert_eq!(twice.status.code(), Some(0));
        let once = run(&["-s", "e-1", "exec-out", "'sh' '-c' 'echo hi'"]);
        assert_eq!(String::from_utf8_lossy(&once.stdout), "ran\n");
        let shell = run(&["-s", "e-1", "shell", "sh", "'-x'"]);
        assert_eq!(shell.status.code(), Some(127));
    }

    #[test]
    fn unquoted_shell_syntax_stops_the_fake() {
        for bad in ["a;b", "$(id)", "'open", "x|y", "a*"] {
            let (_, err, code) = device_words(&["-s", "e-1", "shell", bad]);
            assert_eq!(code, Some(98), "{bad}");
            assert!(err.contains("fake adb:"), "{err}");
        }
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
