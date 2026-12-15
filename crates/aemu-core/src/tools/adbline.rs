//! The adb tab's command line: split into arguments (POSIX-like quoting, our
//! own small parser, never a host shell) and checked against what the tab may
//! run. The command always runs on this device, against the app's own adb
//! server; local files are read from and written to the exports folder only
//! (installs and pushes may also read absolute paths the user typed). Nothing
//! here touches the disk except [`Plan::materialize`].

use super::files::reserve;
use crate::media::safe_file_name;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

/// The longest line, in characters.
pub(crate) const MAX_LINE_CHARS: usize = 4096;
/// The most arguments.
const MAX_ARGS: usize = 256;

/// Splits `line` like a POSIX shell would split words, without expanding
/// anything: whitespace separates arguments, `'...'` is literal, inside
/// `"..."` and outside quotes a backslash escapes a space, a quote or a
/// backslash (before any other character it is kept as it is, so Windows paths
/// such as `C:\Users\me\app.apk` work). An empty line gives no arguments.
pub(crate) fn split_line(line: &str) -> Result<Vec<String>, &'static str> {
    if line.chars().count() > MAX_LINE_CHARS {
        return Err("The line is longer than 4096 characters.");
    }
    if line.contains(['\n', '\r', '\0']) {
        return Err("Enter one line; run several commands one after another.");
    }
    let mut args: Vec<String> = Vec::new();
    let mut cur = String::new();
    // A word has started (also an empty one such as "").
    let mut in_word = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    args.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => cur.push(c),
                        None => return Err(UNBALANCED),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => push_escaped(&mut chars, &mut cur, true),
                        Some(c) => cur.push(c),
                        None => return Err(UNBALANCED),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if chars.peek().is_none() {
                    return Err("The line ends with a backslash.");
                }
                push_escaped(&mut chars, &mut cur, false);
            }
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        args.push(cur);
    }
    if args.len() > MAX_ARGS {
        return Err("Too many arguments (at most 256).");
    }
    Ok(args)
}

const UNBALANCED: &str = "The quotes don't match: close the quote or remove it.";

/// After a backslash: a space, quote or backslash is taken literally, any
/// other character keeps its backslash.
fn push_escaped(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    out: &mut String,
    quoted: bool,
) {
    match chars.peek().copied() {
        Some(c @ ('\\' | '"')) => {
            chars.next();
            out.push(c);
        }
        Some(c @ ('\'' | ' ' | '\t')) if !quoted => {
            chars.next();
            out.push(c);
        }
        _ => out.push('\\'),
    }
}

/// One argument of a planned command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    /// Passed as it is.
    Lit(OsString),
    /// A new folder in the exports folder, named `name` (made unique when the
    /// command is run): a pull or bugreport writes into it.
    OutDir(String),
}

/// A checked command, ready to run as `adb -s <serial> <parts>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    pub parts: Vec<Part>,
    /// The command restarts adbd (root, unroot, reboot): what the app knows
    /// about the device's adbd is out of date afterwards.
    pub restarts_adbd: bool,
}

impl Plan {
    /// The arguments to run, with the output folders created (private, new
    /// names) in `exports`; and those folders.
    pub(crate) fn materialize(
        &self,
        exports: &Path,
    ) -> std::io::Result<(Vec<OsString>, Vec<PathBuf>)> {
        let mut args = Vec::with_capacity(self.parts.len());
        let mut outputs = Vec::new();
        for part in &self.parts {
            match part {
                Part::Lit(a) => args.push(a.clone()),
                Part::OutDir(name) => {
                    let dir = reserve(exports, name, true)?;
                    args.push(dir.clone().into_os_string());
                    outputs.push(dir);
                }
            }
        }
        Ok((args, outputs))
    }
}

/// Checks the arguments of one command line; `exports` is the folder local
/// paths start in. The error is the one-line reason for the tab.
pub(crate) fn plan(args: &[String], exports: &Path) -> Result<Plan, String> {
    let mut i = 0;
    // `adb ...` typed out in full is fine.
    if args.first().is_some_and(|a| a == "adb") {
        i = 1;
    }
    if let Some(opt) = args.get(i).filter(|a| a.starts_with('-')) {
        return Err(global_option(opt));
    }
    let Some(cmd) = args.get(i) else {
        return Err("Type an adb command, for example: devices".into());
    };
    let rest = &args[i + 1..];
    let cmd = cmd.as_str();
    if let Some(why) = refused_command(cmd) {
        return Err(why);
    }
    let lits = |a: &[String]| a.iter().map(|s| Part::Lit(s.into())).collect::<Vec<_>>();
    let mut parts = vec![Part::Lit(cmd.into())];
    let mut restarts_adbd = false;
    match cmd {
        "shell" => {
            let mut k = 0;
            while let Some(o) = rest.get(k).map(String::as_str) {
                match o {
                    "-e" => k += 2,
                    "-n" | "-T" | "-t" | "-tt" | "-x" => k += 1,
                    _ => break,
                }
            }
            if rest.get(k).is_none() {
                return Err("An interactive shell needs the Shell tab. Add a command here, for example: shell dumpsys battery".into());
            }
            parts.extend(lits(rest));
        }
        "exec-out" | "exec-in" => {
            if rest.is_empty() {
                return Err(format!("{cmd} needs a command to run."));
            }
            parts.extend(lits(rest));
        }
        "logcat" => {
            let ends = [
                "-d",
                "-t",
                "-g",
                "-c",
                "-G",
                "-S",
                "-L",
                "-h",
                "--help",
                "--clear",
                "--dump",
                "--buffer-size",
                "--statistics",
                "--last",
                "--tail",
            ];
            if !rest.iter().any(|a| ends.contains(&a.as_str())) {
                return Err("Logcat without -d keeps streaming. Use the Logcat tab, or add -d to print what is there now.".into());
            }
            parts.extend(lits(rest));
        }
        "install" | "install-multiple" | "install-multi-package" => {
            const WITH_VALUE: [&str; 8] = [
                "--abi",
                "--user",
                "--install-location",
                "--install-reason",
                "--originating-uri",
                "--referrer",
                "-p",
                "--pkg",
            ];
            let mut k = 0;
            while k < rest.len() {
                let a = &rest[k];
                if WITH_VALUE.contains(&a.as_str()) {
                    parts.push(Part::Lit(a.into()));
                    if let Some(v) = rest.get(k + 1) {
                        parts.push(Part::Lit(v.into()));
                    }
                    k += 2;
                } else if a.starts_with('-') {
                    parts.push(Part::Lit(a.into()));
                    k += 1;
                } else {
                    parts.push(Part::Lit(local_file(a, exports)?.into_os_string()));
                    k += 1;
                }
            }
        }
        "push" => {
            let (opts, pos) = split_options(rest, &["-z"]);
            if pos.len() < 2 {
                return Err("Use: push <local file> <path on the device>".into());
            }
            parts.extend(lits(&opts));
            for l in &pos[..pos.len() - 1] {
                parts.push(Part::Lit(local_file(l, exports)?.into_os_string()));
            }
            parts.push(Part::Lit(pos[pos.len() - 1].clone().into()));
        }
        "pull" => {
            let (opts, pos) = split_options(rest, &["-z"]);
            if pos.is_empty() {
                return Err("Use: pull <path on the device>".into());
            }
            parts.extend(lits(&opts));
            // With a destination typed, only its last name is kept: the files
            // always land in a new folder of the exports folder.
            let (remotes, name) = if pos.len() >= 2 {
                let dest = &pos[pos.len() - 1];
                (&pos[..pos.len() - 1], dest_name(dest, exports)?)
            } else {
                (&pos[..], None)
            };
            parts.extend(lits(remotes));
            parts.push(Part::OutDir(name.unwrap_or_else(|| "adb-pull".into())));
        }
        "bugreport" => {
            if rest.iter().any(|a| a.starts_with('-')) || rest.len() > 1 {
                return Err(
                    "Use: bugreport (the report is saved in a new folder of the exports folder)"
                        .into(),
                );
            }
            let name = match rest.first() {
                Some(d) => dest_name(d, exports)?,
                None => None,
            };
            parts.push(Part::OutDir(name.unwrap_or_else(|| "bugreport".into())));
        }
        "forward" | "reverse" => {
            check_forward(cmd, rest)?;
            parts.extend(lits(rest));
        }
        "root" | "unroot" | "reboot" => {
            restarts_adbd = true;
            parts.extend(lits(rest));
        }
        _ => parts.extend(lits(rest)),
    }
    Ok(Plan {
        parts,
        restarts_adbd,
    })
}

fn global_option(opt: &str) -> String {
    let short = opt.strip_prefix('-').and_then(|o| {
        let mut c = o.chars();
        match (c.next(), o.starts_with('-')) {
            (Some(c), false) => Some(c),
            _ => None,
        }
    });
    match short {
        Some('s' | 't' | 'd' | 'e') => {
            format!("{opt} isn't needed: commands here always run on this device.")
        }
        Some('P' | 'H' | 'L' | 'a') => format!(
            "{opt} isn't allowed: commands here always use the app's own adb server on this computer."
        ),
        _ => format!("{opt} isn't allowed here. Type the command without adb's global options."),
    }
}

fn refused_command(cmd: &str) -> Option<String> {
    let server = [
        "kill-server",
        "start-server",
        "server",
        "fork-server",
        "nodaemon",
        "reconnect",
        "connect",
        "disconnect",
        "pair",
        "mdns",
        "usb",
        "tcpip",
        "attach",
        "detach",
    ];
    if server.contains(&cmd) || cmd.starts_with("host") {
        return Some(format!(
            "{cmd} changes the adb server or reaches other devices, so it isn't allowed here."
        ));
    }
    if cmd.starts_with("wait-for") {
        return Some(format!(
            "{cmd} would wait for a device that may never come, so it isn't allowed here."
        ));
    }
    let files = ["backup", "restore", "sideload", "sync", "keygen"];
    if files.contains(&cmd) {
        return Some(format!(
            "{cmd} reads or writes files outside the exports folder, so it isn't allowed here."
        ));
    }
    (cmd == "emu").then(|| "emu talks to the emulator console; use the toolbar instead.".into())
}

/// Splits `args` into options (those starting with `-`, and the value of any
/// in `with_value`) and positional arguments.
fn split_options(args: &[String], with_value: &[&str]) -> (Vec<String>, Vec<String>) {
    let (mut opts, mut pos) = (vec![], vec![]);
    let mut k = 0;
    while k < args.len() {
        let a = &args[k];
        if with_value.contains(&a.as_str()) {
            opts.push(a.clone());
            if let Some(v) = args.get(k + 1) {
                opts.push(v.clone());
            }
            k += 2;
        } else if a.starts_with('-') {
            opts.push(a.clone());
            k += 1;
        } else {
            pos.push(a.clone());
            k += 1;
        }
    }
    (opts, pos)
}

/// A local file to read: absolute as typed, or relative to the exports folder
/// (without `..`).
fn local_file(arg: &str, exports: &Path) -> Result<PathBuf, String> {
    let p = Path::new(arg);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    if p.components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(format!(
            "{arg}: a relative path starts in the exports folder and can't use '..'. Use an absolute path for files elsewhere."
        ));
    }
    Ok(exports.join(p))
}

/// The folder name for a typed destination of a pull or bugreport: its last
/// name, made safe; `None` for `.` (no name). A destination outside the
/// exports folder is refused.
fn dest_name(arg: &str, exports: &Path) -> Result<Option<String>, String> {
    let p = Path::new(arg);
    let outside = || {
        format!(
            "{arg}: files always go to the exports folder ({}). Leave the destination out, or give a name inside it.",
            exports.display()
        )
    };
    // Compared as written, so `..` anywhere is refused.
    let plain = p.components().all(|c| {
        !matches!(c, Component::ParentDir)
            && (p.is_absolute() || !matches!(c, Component::Prefix(_)))
    });
    let inside = plain && (!p.is_absolute() || p.starts_with(exports));
    if !inside {
        return Err(outside());
    }
    Ok(p.file_name().and_then(|n| n.to_str()).map(safe_file_name))
}

/// `tcp:<port>` or `localabstract:<name>`: the only local ends of a forward.
fn loopback_spec(spec: &str) -> bool {
    if let Some(port) = spec.strip_prefix("tcp:") {
        return !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u32>().is_ok_and(|p| p <= 65_535);
    }
    spec.strip_prefix("localabstract:")
        .is_some_and(|n| !n.is_empty() && !n.chars().any(char::is_control))
}

fn check_forward(cmd: &str, rest: &[String]) -> Result<(), String> {
    let bad = |spec: &str| {
        format!(
            "{spec}: the end on this computer must be tcp:<port> or localabstract:<name> (it only listens on 127.0.0.1)."
        )
    };
    let mut pos: Vec<&str> = vec![];
    let mut remove = false;
    for a in rest {
        match a.as_str() {
            "--no-rebind" | "--list" | "--remove-all" => {}
            "--remove" => remove = true,
            s if s.starts_with("--") => return Err(format!("{s} isn't known to {cmd}.")),
            s => pos.push(s),
        }
    }
    // forward LOCAL REMOTE; reverse REMOTE LOCAL; --remove takes the local
    // end of forward, the device end of reverse.
    let local = match (cmd, remove) {
        ("forward", _) => pos.first(),
        ("reverse", false) => pos.get(1),
        _ => None,
    };
    if let Some(spec) = local
        && !loopback_spec(spec)
    {
        return Err(bad(spec));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(line: &str) -> Vec<String> {
        split_line(line).unwrap()
    }

    fn args(line: &str) -> Vec<String> {
        split(line)
    }

    fn exports() -> PathBuf {
        PathBuf::from("/exports")
    }

    fn plan_of(line: &str) -> Result<Plan, String> {
        plan(&args(line), &exports())
    }

    fn lits(p: &Plan) -> Vec<String> {
        p.parts
            .iter()
            .map(|p| match p {
                Part::Lit(a) => a.to_string_lossy().into_owned(),
                Part::OutDir(n) => format!("<out:{n}>"),
            })
            .collect()
    }

    fn refused(line: &str) -> String {
        plan_of(line).expect_err(line)
    }

    #[test]
    fn splitting_follows_posix_quoting() {
        assert_eq!(split("install  x.apk"), ["install", "x.apk"]);
        assert_eq!(split("  "), Vec::<String>::new());
        assert_eq!(split(""), Vec::<String>::new());
        assert_eq!(
            split(r#"shell echo "a b" 'c d'"#),
            ["shell", "echo", "a b", "c d"]
        );
        assert_eq!(split(r#"a"b c"d"#), ["ab cd"]);
        assert_eq!(split(r"a\ b"), ["a b"]);
        assert_eq!(split(r#""a\"b""#), [r#"a"b"#]);
        assert_eq!(split(r"'a\b'"), [r"a\b"], "single quotes are literal");
        assert_eq!(split(r#""a\\b""#), [r"a\b"]);
        assert_eq!(
            split(r#"x "" y"#),
            ["x", "", "y"],
            "an empty argument stays"
        );
        assert_eq!(split("''"), [""]);
        assert_eq!(split("a\tb"), ["a", "b"]);
        // Nothing is expanded.
        assert_eq!(
            split("shell echo $HOME `id` ; rm -rf * | cat"),
            [
                "shell", "echo", "$HOME", "`id`", ";", "rm", "-rf", "*", "|", "cat"
            ]
        );
        // Windows paths keep their backslashes.
        assert_eq!(
            split(r"install C:\Users\me\app.apk"),
            ["install", r"C:\Users\me\app.apk"]
        );
    }

    #[test]
    fn unbalanced_quotes_and_odd_lines_are_refused() {
        assert!(split_line("shell echo 'a").unwrap_err().contains("quotes"));
        assert!(split_line("shell echo \"a").unwrap_err().contains("quotes"));
        assert!(
            split_line(r#"shell echo "a\""#)
                .unwrap_err()
                .contains("quotes")
        );
        assert!(
            split_line("shell echo a\\")
                .unwrap_err()
                .contains("backslash")
        );
        for bad in ["a\nb", "a\rb", "a\0b"] {
            assert!(split_line(bad).unwrap_err().contains("one line"), "{bad:?}");
        }
        assert!(split_line(&"a".repeat(4097)).unwrap_err().contains("4096"));
        assert!(split_line(&"a".repeat(4096)).is_ok());
        assert!(
            split_line(&"a ".repeat(300))
                .unwrap_err()
                .contains("Too many")
        );
    }

    #[test]
    fn plain_commands_pass_through_unchanged() {
        let p = plan_of("shell dumpsys battery").unwrap();
        assert_eq!(lits(&p), ["shell", "dumpsys", "battery"]);
        assert!(!p.restarts_adbd);
        assert_eq!(lits(&plan_of("adb devices -l").unwrap()), ["devices", "-l"]);
        assert_eq!(
            lits(&plan_of("logcat -d -v time").unwrap()),
            ["logcat", "-d", "-v", "time"]
        );
        assert_eq!(
            lits(&plan_of("shell -t ls").unwrap()),
            ["shell", "-t", "ls"]
        );
        assert_eq!(
            lits(&plan_of("exec-out screencap -p").unwrap()),
            ["exec-out", "screencap", "-p"]
        );
        // Shell metacharacters stay one argument each: argv only.
        assert_eq!(
            lits(&plan_of(r#"shell "echo a; reboot""#).unwrap()),
            ["shell", "echo a; reboot"]
        );
    }

    #[test]
    fn global_options_that_leave_this_device_are_refused() {
        for opt in ["-s", "-t", "-d", "-e", "-P", "-H", "-L", "-a"] {
            let why = refused(&format!("{opt} other shell id"));
            assert!(why.contains(opt), "{why}");
            assert!(
                why.contains("this device") || why.contains("own adb server"),
                "{why}"
            );
        }
        // Stuck on, or any other option before the command.
        assert!(refused("-sfoo shell id").contains("-sfoo"));
        assert!(refused("-P5037 devices").contains("own adb server"));
        assert!(refused("--one-device x devices").contains("isn't allowed"));
        // After the command the same letters belong to the command.
        assert!(plan_of("install -d -r x.apk").is_ok());
        assert!(plan_of("shell ls -a -d").is_ok());
        assert!(refused("").contains("Type an adb command"));
    }

    #[test]
    fn server_and_other_device_commands_are_refused() {
        for cmd in [
            "kill-server",
            "start-server",
            "reconnect",
            "connect 10.0.0.2",
            "disconnect",
            "pair 10.0.0.2:1 123",
            "wait-for-device",
            "wait-for-usb-device",
            "host:version",
            "host-features",
            "usb",
            "tcpip 5555",
            "mdns check",
            "nodaemon server",
        ] {
            let why = refused(cmd);
            assert!(why.contains("isn't allowed here"), "{cmd}: {why}");
        }
        assert!(plan_of("devices").is_ok());
        assert!(plan_of("get-state").is_ok());
    }

    #[test]
    fn commands_that_touch_other_host_files_are_refused() {
        for cmd in [
            "backup -f x.ab -all",
            "restore x.ab",
            "sideload x.zip",
            "sync",
            "keygen k",
            "emu kill",
        ] {
            assert!(
                refused(cmd).contains("isn't allowed") || refused(cmd).contains("toolbar"),
                "{cmd}"
            );
        }
    }

    #[test]
    fn an_interactive_shell_is_pointed_to_the_shell_tab() {
        for cmd in [
            "shell",
            "shell -t",
            "shell -T -x",
            "shell -e ^",
            "exec-out",
            "exec-in",
        ] {
            let why = refused(cmd);
            assert!(
                why.contains("Shell tab") || why.contains("needs a command"),
                "{cmd}: {why}"
            );
        }
        assert!(plan_of("shell -e ^ id").is_ok());
    }

    #[test]
    fn logcat_must_end_on_its_own() {
        assert!(refused("logcat").contains("Logcat tab"));
        assert!(refused("logcat -v time").contains("Logcat tab"));
        assert!(refused("logcat -T 10").contains("Logcat tab"));
        for ok in [
            "logcat -d",
            "logcat -t 20",
            "logcat -c",
            "logcat -g",
            "logcat --help",
        ] {
            assert!(plan_of(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn install_and_push_resolve_local_paths() {
        let p = plan_of("install -r app.apk").unwrap();
        assert_eq!(lits(&p), ["install", "-r", "/exports/app.apk"]);
        let p = plan_of("install --abi arm64-v8a /abs/a.apk").unwrap();
        assert_eq!(lits(&p), ["install", "--abi", "arm64-v8a", "/abs/a.apk"]);
        let p = plan_of("install-multiple a.apk b.apk").unwrap();
        assert_eq!(
            lits(&p),
            ["install-multiple", "/exports/a.apk", "/exports/b.apk"]
        );
        let p = plan_of("push notes.txt /sdcard/").unwrap();
        assert_eq!(lits(&p), ["push", "/exports/notes.txt", "/sdcard/"]);
        let p = plan_of("push --sync -z brotli a /abs/b /sdcard/x").unwrap();
        assert_eq!(
            lits(&p),
            [
                "push",
                "--sync",
                "-z",
                "brotli",
                "/exports/a",
                "/abs/b",
                "/sdcard/x"
            ]
        );
        assert!(refused("install ../x.apk").contains("'..'"));
        assert!(refused("push a/../../b /sdcard").contains("'..'"));
        assert!(refused("push onlyone").contains("Use: push"));
    }

    #[test]
    fn pull_and_bugreport_always_write_into_a_new_exports_folder() {
        let p = plan_of("pull /sdcard/x.txt").unwrap();
        assert_eq!(lits(&p), ["pull", "/sdcard/x.txt", "<out:adb-pull>"]);
        // A typed destination only gives the folder its name.
        let p = plan_of("pull /sdcard/x.txt mine").unwrap();
        assert_eq!(lits(&p), ["pull", "/sdcard/x.txt", "<out:mine>"]);
        let p = plan_of("pull -a /sdcard/a /sdcard/b ./out").unwrap();
        assert_eq!(
            lits(&p),
            ["pull", "-a", "/sdcard/a", "/sdcard/b", "<out:out>"]
        );
        let p = plan_of("pull /sdcard/x /exports/inside").unwrap();
        assert_eq!(lits(&p), ["pull", "/sdcard/x", "<out:inside>"]);
        let p = plan_of("pull /sdcard/x .").unwrap();
        assert_eq!(lits(&p), ["pull", "/sdcard/x", "<out:adb-pull>"]);
        let p = plan_of("pull /sdcard/x \"..hidden:name\"").unwrap();
        assert_eq!(lits(&p), ["pull", "/sdcard/x", "<out:hidden_name>"]);
        for outside in ["/tmp/x", "../x", "a/../../x", "/exports/../etc"] {
            let why = refused(&format!("pull /sdcard/x {outside}"));
            assert!(why.contains("exports folder"), "{outside}: {why}");
        }
        let p = plan_of("bugreport").unwrap();
        assert_eq!(lits(&p), ["bugreport", "<out:bugreport>"]);
        let p = plan_of("bugreport report1").unwrap();
        assert_eq!(lits(&p), ["bugreport", "<out:report1>"]);
        assert!(refused("bugreport /etc/x").contains("exports folder"));
        assert!(refused("bugreport -x").contains("Use: bugreport"));
        assert!(refused("pull").contains("Use: pull"));
    }

    #[test]
    fn output_folders_are_new_private_and_unique() {
        let tmp = tempfile::tempdir().unwrap();
        let p = plan(&args("pull /sdcard/x"), tmp.path()).unwrap();
        let (a, out_a) = p.materialize(tmp.path()).unwrap();
        let (b, out_b) = p.materialize(tmp.path()).unwrap();
        assert_eq!(out_a, [tmp.path().join("adb-pull")]);
        assert_eq!(out_b, [tmp.path().join("adb-pull-2")]);
        assert_eq!(a.last().unwrap(), tmp.path().join("adb-pull").as_os_str());
        assert_eq!(b.last().unwrap(), tmp.path().join("adb-pull-2").as_os_str());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out_a[0]).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn forward_and_reverse_listen_on_loopback_only() {
        for ok in [
            "forward tcp:8080 tcp:8080",
            "forward --no-rebind tcp:0 tcp:80",
            "forward localabstract:x jdwp:1234",
            "forward --list",
            "forward --remove tcp:8080",
            "forward --remove-all",
            "reverse tcp:9000 tcp:8000",
            "reverse --list",
            "reverse --remove tcp:9000",
        ] {
            assert!(plan_of(ok).is_ok(), "{ok}");
        }
        for bad in [
            "forward localfilesystem:/tmp/s tcp:80",
            "forward local:/tmp/s tcp:80",
            "forward tcp:70000 tcp:80",
            "forward tcp: tcp:80",
            "forward tcp:80a tcp:80",
            "forward 0.0.0.0:80 tcp:80",
            "forward --remove localfilesystem:/x",
            "reverse tcp:9000 localfilesystem:/tmp/s",
            "reverse tcp:9000 tcp:99999",
            "forward --bind-all tcp:1 tcp:2",
        ] {
            let why = refused(bad);
            assert!(
                why.contains("tcp:<port>") || why.contains("isn't known"),
                "{bad}: {why}"
            );
        }
    }

    #[test]
    fn root_unroot_and_reboot_mark_adbd_as_restarted() {
        for c in ["root", "unroot", "reboot", "reboot recovery"] {
            assert!(plan_of(c).unwrap().restarts_adbd, "{c}");
        }
        assert!(!plan_of("devices").unwrap().restarts_adbd);
    }
}
