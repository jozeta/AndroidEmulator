use super::*;

const V: &str = "17.32.1";

/// Every fixed script with its file name.
const SCRIPTS: [(&str, &str); 10] = [
    ("server_start.sh", SERVER_START_SH),
    ("server_stop.sh", SERVER_STOP_SH),
    ("server_health.sh", SERVER_HEALTH_SH),
    ("inject_run.sh", INJECT_RUN_SH),
    ("run_stop.sh", RUN_STOP_SH),
    ("install_check.sh", INSTALL_CHECK_SH),
    ("secure.sh", SECURE_SH),
    ("run_list.sh", RUN_LIST_SH),
    ("run_secure.sh", RUN_SECURE_SH),
    ("run_unlink.sh", RUN_UNLINK_SH),
];

#[test]
fn inject_wrapper_refusals_have_our_reasons() {
    // Every refusal the wrapper prints is known, and nothing else is one.
    let printed: Vec<&str> = INJECT_RUN_SH
        .split("echo '")
        .skip(1)
        .filter_map(|s| s.split('\'').next())
        .collect();
    assert_eq!(printed.len(), 10, "{printed:?}");
    for line in printed {
        assert!(inject_refusal(line).is_some(), "{line}");
    }
    assert_eq!(
        inject_refusal("error script\r"),
        Some("The run's script isn't on the device")
    );
    for other in [
        "",
        "error",
        "error scripts",
        "{\"type\":\"error\"}",
        "plain",
    ] {
        assert_eq!(inject_refusal(other), None, "{other}");
    }
}

#[test]
fn run_script_is_made_root_only_and_checked() {
    assert_eq!(
        run_secure_args(RunId(5)),
        ["sh", "-c", RUN_SECURE_SH, "sh", "5"].map(str::to_owned)
    );
    assert_eq!(
        run_unlink_args(RunId(5)),
        ["sh", "-c", RUN_UNLINK_SH, "sh", "5"].map(str::to_owned)
    );
    for want in [
        "chown 0:0 /data/local/tmp/aemu-frida/run/\"$1\".js && chmod 600 /data/local/tmp/aemu-frida/run/\"$1\".js;",
        "stat -c '%u %a' /data/local/tmp/aemu-frida/run/\"$1\".js 2>/dev/null | grep -qx '0 600' ||",
        "grep -cx '0 700' | grep -qx 2 ||",
        "[ -L /data/local/tmp/aemu-frida/run/\"$1\".js ]",
    ] {
        assert!(RUN_SECURE_SH.contains(want), "{want}");
    }
    // The unlink removes the script only, never the pid file.
    assert!(RUN_UNLINK_SH.contains("rm -f /data/local/tmp/aemu-frida/run/\"$1\".js ||"));
    assert!(!RUN_UNLINK_SH.contains(".pid"));
    assert_eq!(parse_run_file("ok\n"), Ok(()));
    for (out, part) in [
        ("error owner\n", "root's own"),
        ("error root\n", "root"),
        ("error folder\n", "unusable"),
        ("error file\n", "plain file"),
        ("error arguments\n", "refused"),
        ("", "unexpected"),
        ("ok\nok\n", "unexpected"),
        ("\u{1b}[1mok\n", "unexpected"),
    ] {
        match parse_run_file(out) {
            Err(r) => assert!(r.contains(part), "{out:?}: {r}"),
            Ok(()) => panic!("{out:?} passed"),
        }
    }
}

#[test]
fn start_kills_its_server_when_the_pid_file_fails() {
    // The pid-file write is the only "error pid" of the start script, and
    // its failure branch kills the server it just started.
    let line = SERVER_START_SH
        .lines()
        .find(|l| l.contains("run/fs.pid ||"))
        .unwrap_or_default();
    assert!(line.starts_with("echo $! > "), "{line}");
    assert!(
        line.contains("|| { kill -9 \"$!\" 2>/dev/null; echo \"error pid\"; exit 68; }"),
        "{line}"
    );
    assert_eq!(
        SERVER_START_SH.matches("error pid").count(),
        2,
        "comment and branch"
    );
    assert!(parse_start("error pid\n").is_err_and(|r| r.contains("was stopped")));
}

#[test]
fn secure_makes_every_folder_root_owned_and_checks_it() {
    assert_eq!(
        secure_args(V),
        ["sh", "-c", SECURE_SH, "sh", V].map(str::to_owned)
    );
    for want in [
        "chown 0:0 /data/local/tmp/aemu-frida /data/local/tmp/aemu-frida/\"$1\" /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv ||",
        "chmod 700 /data/local/tmp/aemu-frida /data/local/tmp/aemu-frida/\"$1\" /data/local/tmp/aemu-frida/run /data/local/tmp/aemu-frida/srv ||",
        "grep -cx '0 700' | grep -qx 4 ||",
        "chmod 700 /data/local/tmp/aemu-frida/\"$1\"/aemu-fs;",
        "chmod 700 /data/local/tmp/aemu-frida/\"$1\"/aemu-fi;",
    ] {
        assert!(SECURE_SH.contains(want), "{want}");
    }
    assert_eq!(parse_secure("ok\n"), Ok(()));
    assert_eq!(parse_secure("ok\r\n"), Ok(()));
    for (out, part) in [
        ("error owner\n", "root's own"),
        ("error root\n", "root"),
        ("error folder\n", "unusable"),
        ("error file\n", "plain file"),
        ("", "unexpected"),
        ("ok\nok\n", "unexpected"),
        ("\u{1b}[1mok\n", "unexpected"),
    ] {
        match parse_secure(out) {
            Err(r) => assert!(r.contains(part), "{out:?}: {r}"),
            Ok(()) => panic!("{out:?} passed"),
        }
    }
}

#[test]
fn run_list_is_parsed() {
    assert_eq!(
        run_list_args(),
        ["sh", "-c", RUN_LIST_SH, "sh"].map(str::to_owned)
    );
    assert_eq!(parse_run_list("end\n"), Some(vec![]));
    assert_eq!(
        parse_run_list("run 3\nrun 12\nend\n"),
        Some(vec![RunId(3), RunId(12)])
    );
    // Ids are 64-bit (a random start per app run).
    assert_eq!(
        parse_run_list("run 9007199254740991\nend\n"),
        Some(vec![RunId(9_007_199_254_740_991)])
    );
    assert!(RUN_LIST_SH.contains("'[1-9][0-9]{0,18}[.](pid|js)'"));
    let many: String = (1..=65).map(|n| format!("run {n}\n")).collect();
    for bad in [
        "run 12345678901234567890\nend\n",
        "",
        "run 3\n",
        "run 0\nend\n",
        "run 03\nend\n",
        "run x\nend\n",
        "error root\n",
        many.as_str(),
    ] {
        assert_eq!(parse_run_list(bad), None, "{bad:?}");
    }
}

/// `/proc/net/tcp` then `/proc/net/tcp6`: loopback listeners on 41234
/// (127.0.0.1), 7000 (::1) and 8001 (::ffff:127.0.0.1); 8080 and 8002 listen
/// on every address; 5000 is an established connection.
const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:A112 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000000000000000 100 0 0 10 0
   2: 0100007F:1388 0100007F:A000 01 00000000:00000000 00:00000000 00000000     0        0 12347 1 0000000000000000 100 0 0 10 0
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1B58 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:1F41 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23 1 0000000000000000 100 0 0 10 0
   2: 00000000000000000000000000000000:1F42 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 24 1 0000000000000000 100 0 0 10 0
";

fn health_out(head: &str) -> String {
    format!("{head}tcp\n{TCP}end\n")
}

fn token() -> ServerToken {
    match ServerToken::new_random() {
        Ok(t) => t,
        Err(e) => panic!("no token: {e}"),
    }
}

#[test]
fn token_debug_is_redacted() {
    let t = token();
    let hex = t.expose().to_owned();
    assert_eq!(format!("{t:?}"), "[token]");
    assert_eq!(format!("{t}"), "[token]");
    let plan = ServerPlan {
        port: 41234,
        token: t,
    };
    let shown = format!("{plan:?} {plan:#?}");
    assert!(!shown.contains(&hex), "{shown}");
    assert!(shown.contains("[token]"));
}

#[test]
fn token_is_32_hex() {
    let a = token();
    let b = token();
    for t in [&a, &b] {
        assert_eq!(t.expose().len(), 32);
        assert!(
            t.expose()
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        );
    }
    assert_ne!(a.expose(), b.expose());
}

#[test]
fn start_args_pass_values_after_placeholder() {
    let plan = ServerPlan {
        port: 41234,
        token: token(),
    };
    let args = server_start_args(V, &plan);
    assert_eq!(
        args,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            SERVER_START_SH.to_owned(),
            "sh".to_owned(),
            V.to_owned(),
            "41234".to_owned(),
        ]
    );
    // The token goes on stdin, never into the adb command line.
    assert!(args.iter().all(|a| !a.contains(plan.token.expose())));
    assert_eq!(server_start_stdin(&plan), plan.token.expose());
    assert!(SERVER_START_SH.contains("head -n 1 | tr -cd 0-9a-f"));
    assert!(!SERVER_START_SH.contains(plan.token.expose()));
    assert!(!SERVER_START_SH.contains("41234"));
    assert_eq!(
        server_health_args(V),
        ["sh", "-c", SERVER_HEALTH_SH, "sh", V].map(str::to_owned)
    );
    assert_eq!(
        server_stop_args(),
        ["sh", "-c", SERVER_STOP_SH, "sh"].map(str::to_owned)
    );
    assert_eq!(
        install_check_args(V, FridaTool::Inject),
        ["sh", "-c", INSTALL_CHECK_SH, "sh", V, "aemu-fi"].map(str::to_owned)
    );
    assert_eq!(
        install_check_args(V, FridaTool::Server),
        ["sh", "-c", INSTALL_CHECK_SH, "sh", V, "aemu-fs"].map(str::to_owned)
    );
    assert_eq!(
        run_stop_args(RunId(7)),
        ["sh", "-c", RUN_STOP_SH, "sh", "7"].map(str::to_owned)
    );
}

/// Each `$` in `script` is followed by `1`..`9`, `$` or `!`, and there is no
/// backtick: values never reach the text by interpolation.
fn interpolation_problems(script: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if script.contains('`') {
        problems.push("backtick".to_owned());
    }
    let mut chars = script.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            continue;
        }
        match chars.next() {
            Some('1'..='9' | '$' | '!') => {}
            other => problems.push(format!("${}", other.map(String::from).unwrap_or_default())),
        }
    }
    problems
}

#[test]
fn scripts_have_no_value_interpolation() {
    for (name, script) in SCRIPTS {
        assert!(!script.is_empty(), "{name} is empty");
        assert_eq!(
            interpolation_problems(script),
            Vec::<String>::new(),
            "{name}"
        );
    }
    // The check itself catches what it must.
    for bad in [
        "${x}", "$(id)", "$x", "$0", "$#", "$?", "a`id`", "$@", "$*", "$",
    ] {
        assert!(!interpolation_problems(bad).is_empty(), "{bad}");
    }
}

#[test]
fn scripts_use_the_device_root() {
    for (name, script) in SCRIPTS {
        assert!(script.contains(DEVICE_ROOT), "{name}");
        // Every path is under the root: no other folder is written.
        assert!(!script.contains("/data/local/tmp/ "), "{name}");
    }
    assert_eq!(version_dir(V), "/data/local/tmp/aemu-frida/17.32.1");
    assert_eq!(
        run_script_path(RunId(3)),
        "/data/local/tmp/aemu-frida/run/3.js"
    );
}

#[cfg(unix)]
#[test]
fn scripts_parse_as_sh() {
    for (name, script) in SCRIPTS {
        let out = std::process::Command::new("sh")
            .args(["-n", "-c", script])
            .output();
        match out {
            Ok(o) => assert!(
                o.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => panic!("sh: {e}"),
        }
    }
}

#[test]
fn health_running_with_matching_port() {
    let out = health_out("pid 4321\nstate ours\nlisten 127.0.0.1:41234\n");
    assert_eq!(
        parse_health(&out, Some(41234)),
        ServerHealth::Running {
            pid: 4321,
            port: 41234
        }
    );
    // Without an expected port, the one on the command line counts.
    assert_eq!(
        parse_health(&out, None),
        ServerHealth::Running {
            pid: 4321,
            port: 41234
        }
    );
    // CRLF from a pty is fine.
    let crlf = out.replace('\n', "\r\n");
    assert_eq!(
        parse_health(&crlf, Some(41234)),
        ServerHealth::Running {
            pid: 4321,
            port: 41234
        }
    );
}

#[test]
fn health_unhealthy_when_port_not_listening() {
    // 41235 is nowhere in the table.
    let out = health_out("pid 4321\nstate ours\nlisten 127.0.0.1:41235\n");
    assert!(matches!(
        parse_health(&out, Some(41235)),
        ServerHealth::Unhealthy(_)
    ));
    // 8080 listens, but on every address, not loopback.
    let out = health_out("pid 4321\nstate ours\nlisten 127.0.0.1:8080\n");
    assert!(matches!(
        parse_health(&out, Some(8080)),
        ServerHealth::Unhealthy(_)
    ));
    // Started on another port than the one we chose.
    let out = health_out("pid 4321\nstate ours\nlisten 127.0.0.1:41234\n");
    assert!(matches!(
        parse_health(&out, Some(7000)),
        ServerHealth::Unhealthy(_)
    ));
    // The process ended, or the pid is someone else's.
    let dead = health_out("pid 4321\nstate dead\n");
    assert!(matches!(
        parse_health(&dead, Some(41234)),
        ServerHealth::Unhealthy(_)
    ));
    let foreign = health_out("pid 4321\nstate foreign\n");
    assert!(matches!(
        parse_health(&foreign, Some(41234)),
        ServerHealth::Unhealthy(_)
    ));
    // Cut short, refused, garbage.
    for bad in [
        "pid 4321\nstate ours\nlisten 127.0.0.1:41234\ntcp\n",
        "error root\n",
        "",
        "pid x\nstate ours\ntcp\nend\n",
        "pid 4321\nstate ours\ntcp\nend\n",
    ] {
        assert!(
            matches!(parse_health(bad, Some(41234)), ServerHealth::Unhealthy(_)),
            "{bad:?}"
        );
    }
    // The reason never quotes device text.
    let hostile = health_out("pid 4321\nstate <script>\n");
    match parse_health(&hostile, Some(41234)) {
        ServerHealth::Unhealthy(r) => assert!(!r.contains("<script>"), "{r}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn health_stopped_without_pid_file() {
    let out = health_out("pid none\n");
    assert_eq!(parse_health(&out, Some(41234)), ServerHealth::Stopped);
    assert_eq!(parse_health(&out, None), ServerHealth::Stopped);
}

#[test]
fn listening_ports_loopback_only() {
    assert_eq!(parse_listening_ports(TCP), vec![7000, 8001, 41234]);
    assert_eq!(parse_listening_ports(""), Vec::<u16>::new());
    // Other 127/8 addresses are loopback too; junk is skipped.
    let more = "   0: 0200007F:0050 00000000:0000 0A x\n   1: zz:0050 00000000:0000 0A\n   2: 0100007F:FFFFF 0 0A\n   3: 0100007F 0 0A\n";
    assert_eq!(parse_listening_ports(more), vec![80]);
}

#[test]
fn inject_args_spawn_and_pid() {
    let spawn = inject_args(V, RunId(5), &InjectTarget::Spawn("com.example.app".into()));
    assert_eq!(
        spawn,
        Ok([
            "sh",
            "-c",
            INJECT_RUN_SH,
            "sh",
            V,
            "5",
            "-f",
            "com.example.app"
        ]
        .map(str::to_owned)
        .to_vec())
    );
    let pid = inject_args(V, RunId(6), &InjectTarget::Pid(1234));
    assert_eq!(
        pid,
        Ok(["sh", "-c", INJECT_RUN_SH, "sh", V, "6", "-p", "1234"]
            .map(str::to_owned)
            .to_vec())
    );
    assert_eq!(
        inject_args(V, RunId(6), &InjectTarget::Pid(0)),
        Err(PlanError::InvalidPid)
    );
    // The wrapper runs aemu-fi with the run's script and QuickJS.
    assert!(INJECT_RUN_SH.contains("aemu-fi \"$3\" \"$4\" -s"));
    assert!(INJECT_RUN_SH.contains("-R qjs"));
    assert!(INJECT_RUN_SH.contains("echo $$ >"));
}

#[test]
fn bad_package_in_spawn_is_refused() {
    for bad in [
        "",
        "com",
        "-f",
        "--help",
        "com.example;id",
        "com.example app",
        "com.example'x",
        "1com.example",
        "com..example",
        "com.example/",
    ] {
        assert_eq!(
            inject_args(V, RunId(1), &InjectTarget::Spawn(bad.into())),
            Err(PlanError::InvalidPackage),
            "{bad:?}"
        );
    }
}

#[test]
fn install_check_output_is_parsed() {
    let sha = "a".repeat(64);
    assert_eq!(
        parse_install_check(&format!("sha {sha}\n")),
        Some(InstalledFile::Sha256(sha.clone()))
    );
    assert_eq!(
        parse_install_check("missing\n"),
        Some(InstalledFile::Missing)
    );
    for bad in [
        "",
        "sha \n",
        "error arguments\n",
        &format!("sha {}\n", "A".repeat(64)),
        &format!("sha {}\n", "a".repeat(63)),
        &format!("sha {sha}\nmissing\n"),
    ] {
        assert_eq!(parse_install_check(bad), None, "{bad:?}");
    }
}

#[test]
fn stop_output_is_parsed() {
    assert_eq!(parse_stop("pid none\nend\n"), Some(StopOutcome::NotRunning));
    assert_eq!(
        parse_stop("state dead\nend\n"),
        Some(StopOutcome::NotRunning)
    );
    assert_eq!(
        parse_stop("state foreign\nend\n"),
        Some(StopOutcome::Foreign)
    );
    assert_eq!(parse_stop("stopped\nend\n"), Some(StopOutcome::Stopped));
    assert_eq!(parse_stop("killed\r\nend\r\n"), Some(StopOutcome::Killed));
    for bad in ["", "stopped\n", "error root\n", "end\n", "nonsense\nend\n"] {
        assert_eq!(parse_stop(bad), None, "{bad:?}");
    }
}

#[test]
fn start_output_is_parsed() {
    assert_eq!(parse_start("started 4321\n"), Ok(4321));
    for bad in [
        "",
        "started 0\n",
        "started x\n",
        "started 1\nstarted 2\n",
        "error running\n",
        "error root\n",
        "\u{1b}[31mstarted 5\n",
    ] {
        match parse_start(bad) {
            Err(reason) => assert!(!reason.contains('\u{1b}') && !reason.is_empty()),
            Ok(p) => panic!("{bad:?} gave {p}"),
        }
    }
}

#[test]
fn start_failures_say_what_may_run() {
    for nothing in [
        "error arguments\n",
        "error root\n",
        "error folder\n",
        "error missing\n",
    ] {
        assert_eq!(
            start_failure(nothing),
            StartFailure::NothingStarted,
            "{nothing:?}"
        );
    }
    assert_eq!(start_failure("error running\n"), StartFailure::OursRunning);
    for unknown in [
        "error pid\n",
        "",
        "started 1\nWARNING: linker\n",
        "started x\n",
    ] {
        assert_eq!(start_failure(unknown), StartFailure::Unknown, "{unknown:?}");
    }
}

#[test]
fn health_needs_a_root_owned_listener() {
    // The same loopback port, but the socket belongs to an app (uid 10123).
    let tcp = "   0: 0100007F:A112 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10123        0 12345 1 0000000000000000 100 0 0 10 0\n";
    let out = format!("pid 4321\nstate ours\nlisten 127.0.0.1:41234\ntcp\n{tcp}end\n");
    assert!(matches!(
        parse_health(&out, Some(41234)),
        ServerHealth::Unhealthy(_)
    ));
    // parse_listening_ports itself still lists it.
    assert_eq!(parse_listening_ports(tcp), vec![41234]);
}

#[test]
fn run_stop_removes_the_pid_file_only_when_nothing_of_ours_runs() {
    // The removal sits in the `then` branch of the stop, which succeeds only
    // for no pid, a dead pid, stopped or killed; foreign exits non-zero.
    let lines: Vec<&str> = RUN_STOP_SH.lines().collect();
    let rm: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("rm -f"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(rm.len(), 1, "one removal");
    let at = rm.first().copied().unwrap_or(0);
    assert!(at > 0 && lines.get(at - 1).is_some_and(|l| l.ends_with("; then")));
    assert!(lines.get(at + 1) == Some(&"fi"));
    assert!(RUN_STOP_SH.contains("echo \"state foreign\"; exit 3;"));
    assert!(SERVER_STOP_SH.contains("echo \"state foreign\"; exit 3;"));
    // Every other outcome of the inner script exits 0.
    for outcome in [
        "echo \"pid none\"; exit 0;",
        "echo \"state dead\"; exit 0;",
        "echo stopped; exit 0;",
    ] {
        assert!(RUN_STOP_SH.contains(outcome), "{outcome}");
    }
    // The wrapper carries the marker run_stop looks for, as a line of its own.
    assert!(
        INJECT_RUN_SH
            .lines()
            .any(|l| l == "# aemu-frida inject wrapper")
    );
    assert!(
        !RUN_STOP_SH
            .lines()
            .any(|l| l == "# aemu-frida inject wrapper")
    );
}

/// Runs `run_stop.sh` on the host with shims: `id` says root, `head` serves
/// the pid file and `/proc/<pid>/cmdline` from the test, `rm` only records.
/// `kill` is the shell's own, so the pid is a real detached `sleep`.
#[cfg(unix)]
mod run_stop_on_host {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    struct Run {
        out: String,
        removed: String,
    }

    fn write(path: &Path, text: &[u8]) {
        if let Err(e) = std::fs::write(path, text) {
            panic!("write {}: {e}", path.display());
        }
    }

    fn shim(dir: &Path, name: &str, body: &str) {
        let path = dir.join(name);
        write(&path, format!("#!/bin/sh\n{body}").as_bytes());
        let ok = Command::new("chmod")
            .arg("755")
            .arg(&path)
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "chmod {name}");
    }

    fn sh_out(args: &[&str]) -> String {
        match Command::new("sh").args(args).output() {
            Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_owned(),
            Err(e) => panic!("sh: {e}"),
        }
    }

    /// A `sleep` whose parent has exited, so it is reaped when killed.
    fn detached_sleep() -> String {
        sh_out(&["-c", "sleep 30 >/dev/null 2>&1 & echo $!"])
    }

    fn alive(pid: &str) -> bool {
        Command::new("sh")
            .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn run_stop(run: u32, pid: &str, cmdline: &[u8]) -> Run {
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let bin = dir.path().join("bin");
        if let Err(e) = std::fs::create_dir(&bin) {
            panic!("mkdir: {e}");
        }
        let cmdline_file = dir.path().join("cmdline");
        write(&cmdline_file, cmdline);
        let log = dir.path().join("rm.log");
        write(&log, b"");
        let real_head = sh_out(&["-c", "command -v head"]);
        shim(&bin, "id", "echo 0\n");
        shim(&bin, "rm", "echo \"rm $*\" >> \"$RM_LOG\"\n");
        shim(
            &bin,
            "head",
            "for a in \"$@\"; do last=\"$a\"; done\ncase \"$last\" in\n  /data/local/tmp/aemu-frida/run/*.pid) printf '%s' \"$FAKE_PID\" ;;\n  /proc/*/cmdline) cat \"$FAKE_CMDLINE\" ;;\n  *) exec \"$REAL_HEAD\" \"$@\" ;;\nesac\n",
        );
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let id = run.to_string();
        let out = Command::new("sh")
            .args(["-c", RUN_STOP_SH, "sh", &id])
            .env("PATH", path)
            .env("FAKE_PID", pid)
            .env("FAKE_CMDLINE", &cmdline_file)
            .env("RM_LOG", &log)
            .env("REAL_HEAD", real_head)
            .output();
        let out = match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            Err(e) => panic!("sh: {e}"),
        };
        let removed = std::fs::read_to_string(&log).unwrap_or_default();
        Run { out, removed }
    }

    fn nul_joined(args: &[&str]) -> Vec<u8> {
        let mut c = Vec::new();
        for arg in args {
            c.extend_from_slice(arg.as_bytes());
            c.push(0);
        }
        c
    }

    fn wrapper_cmdline(run: u32) -> Vec<u8> {
        let id = run.to_string();
        nul_joined(&[
            "sh",
            "-c",
            INJECT_RUN_SH,
            "sh",
            V,
            &id,
            "-f",
            "com.example.app",
        ])
    }

    fn fi_cmdline(run: u32) -> Vec<u8> {
        let script = format!("/data/local/tmp/aemu-frida/run/{run}.js");
        nul_joined(&[
            "/data/local/tmp/aemu-frida/17.32.1/aemu-fi",
            "-f",
            "com.example.app",
            "-s",
            &script,
            "-R",
            "qjs",
        ])
    }

    fn force_kill(pid: &str) {
        let _ = Command::new("kill").args(["-9", pid]).status();
    }

    #[test]
    fn foreign_keeps_the_pid_file() {
        let pid = detached_sleep();
        let cases = [
            nul_joined(&["/system/bin/app_process64"]),
            // Our wrapper, but another run's.
            wrapper_cmdline(6),
            // aemu-fi, but with another run's script.
            fi_cmdline(6),
            // A shell without the wrapper's marker.
            nul_joined(&[
                "sh",
                "-c",
                "sleep 30",
                "sh",
                V,
                "5",
                "-f",
                "com.example.app",
            ]),
        ];
        for cmdline in cases {
            let run = run_stop(5, &pid, &cmdline);
            assert_eq!(run.out, "state foreign\nend\n");
            assert_eq!(run.removed, "", "the pid file stays");
            assert!(alive(&pid), "a foreign process is left alone");
        }
        force_kill(&pid);
    }

    #[test]
    fn wrapper_shell_and_aemu_fi_are_stopped_and_cleaned_up() {
        for cmdline in [wrapper_cmdline(5), fi_cmdline(5)] {
            let pid = detached_sleep();
            let run = run_stop(5, &pid, &cmdline);
            assert!(
                run.out == "stopped\nend\n" || run.out == "killed\nend\n",
                "{}",
                run.out
            );
            assert!(run.removed.contains("/data/local/tmp/aemu-frida/run/5.pid"));
            assert!(run.removed.contains("/data/local/tmp/aemu-frida/run/5.js"));
            force_kill(&pid);
        }
    }

    #[test]
    fn dead_or_missing_pid_cleans_up() {
        let pid = detached_sleep();
        force_kill(&pid);
        for _ in 0..50 {
            if !alive(&pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let run = run_stop(5, &pid, b"");
        assert_eq!(run.out, "state dead\nend\n");
        assert!(run.removed.contains("run/5.pid"));
        let run = run_stop(5, "", b"");
        assert_eq!(run.out, "pid none\nend\n");
        assert!(run.removed.contains("run/5.pid"));
    }
}
