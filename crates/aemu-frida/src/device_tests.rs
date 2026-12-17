use super::*;

const V: &str = "17.32.1";

/// Every fixed script with its file name.
const SCRIPTS: [(&str, &str); 6] = [
    ("server_start.sh", SERVER_START_SH),
    ("server_stop.sh", SERVER_STOP_SH),
    ("server_health.sh", SERVER_HEALTH_SH),
    ("inject_run.sh", INJECT_RUN_SH),
    ("run_stop.sh", RUN_STOP_SH),
    ("install_check.sh", INSTALL_CHECK_SH),
];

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
            plan.token.expose().to_owned(),
        ]
    );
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
