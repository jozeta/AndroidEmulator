//! Live check of the developer-tool adb operations against a running Research
//! device of the app. Ignored by default.
//!
//! ```sh
//! AEMU_LIVE_ADB=<adb path> AEMU_LIVE_ADB_PORT=<port> AEMU_LIVE_SERIAL=emulator-5554 \
//!   cargo test -p aemu-adb --test live_adb -- --ignored
//! ```

use std::time::Duration;

use aemu_adb::{
    Adb, DUMPSYS_WINDOWS_ARGV, dump_result, get_app_links_argv, has_app_links_header,
    parse_app_links, parse_threadtime, parse_windows, shell_user_prefix, ui_dump_argv,
};

/// The adb binary, port and serial to use, or which variable is missing.
fn settings() -> Result<(String, u16, String), &'static str> {
    let var = |name: &'static str| std::env::var(name).map_err(|_| name);
    let bin = var("AEMU_LIVE_ADB")?;
    let port = var("AEMU_LIVE_ADB_PORT")?
        .parse()
        .map_err(|_| "AEMU_LIVE_ADB_PORT (a port number)")?;
    Ok((bin, port, var("AEMU_LIVE_SERIAL")?))
}

#[tokio::test]
#[ignore = "needs a running Research device; see the module docs"]
async fn live_developer_tools() {
    let (bin, port, serial) = match settings() {
        Ok(s) => s,
        Err(name) => {
            eprintln!("live_developer_tools skipped: set {name} (see the module docs)");
            return;
        }
    };
    let adb = Adb::new(bin.into(), port, Vec::new());

    assert!(adb.ensure_root(&serial).await.expect("ensure_root"));

    let pkgs = adb.list_packages(&serial, true).await.expect("packages");
    assert!(pkgs.iter().any(|p| p.package == "com.android.settings"));

    let procs = adb.processes(&serial).await.expect("processes");
    assert!(procs.iter().any(|p| p.name.contains("system_server")));

    adb.list_dir(&serial, &[], "/sdcard")
        .await
        .expect("list_dir");

    let mut log = adb.logcat(&serial, &[]).await.expect("logcat");
    let parsed = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(line) = log.next_line().await {
            if parse_threadtime(&line).is_some() {
                return true;
            }
        }
        false
    })
    .await;
    log.kill().await;
    assert!(
        matches!(parsed, Ok(true)),
        "no parsable logcat line within 10 s"
    );

    let mut sh = adb.shell_pty(&serial, 24, 80).await.expect("shell_pty");
    sh.write(b"id -u\r").await.expect("write");
    let answer = tokio::time::timeout(Duration::from_secs(10), async {
        let mut text = String::new();
        while let Some(chunk) = sh.next_chunk().await {
            text.push_str(&String::from_utf8_lossy(&chunk));
            if text.lines().any(|l| l.trim() == "0") {
                return true;
            }
        }
        false
    })
    .await;
    sh.kill().await;
    assert!(
        matches!(answer, Ok(true)),
        "shell did not answer 0 to id -u"
    );
}

/// Every device argument reaches the device's shell as one word, whatever the
/// adb version does to arguments after the first (adb 37 quotes them again).
#[tokio::test]
#[ignore = "needs a running device; see the module docs"]
async fn live_exec_out_keeps_each_argument_one_word() {
    let (bin, port, serial) = match settings() {
        Ok(s) => s,
        Err(name) => {
            eprintln!("live_exec_out_keeps_each_argument_one_word skipped: set {name}");
            return;
        }
    };
    let adb = Adb::new(bin.into(), port, Vec::new());
    let out = adb
        .exec_out_bytes(
            &serial,
            &["sh", "-c", "printf %s \"$1\"", "sh", "a b;c"],
            1024,
            Duration::from_secs(10),
        )
        .await
        .expect("exec-out");
    assert_eq!(String::from_utf8_lossy(&out.bytes), "a b;c");
}

/// Runs one device command line (each argument one quoted word, as the core
/// sends it) and returns its output.
async fn run(adb: &Adb, serial: &str, args: &[&str]) -> String {
    adb.shell(serial, args)
        .await
        .unwrap_or_else(|e| panic!("{args:?}: {e}"))
}

/// App Standby (spec D7.4): `am set-inactive` changes what `am get-inactive`
/// reads, with the same command lines the core sends. Settings is the app
/// used; it is made active again and the battery reset at the end.
#[tokio::test]
#[ignore = "needs a running device; see the module docs"]
async fn live_standby_set_and_read() {
    let (bin, port, serial) = match settings() {
        Ok(s) => s,
        Err(name) => {
            eprintln!("live_standby_set_and_read skipped: set {name}");
            return;
        }
    };
    let adb = Adb::new(bin.into(), port, Vec::new());
    let pkg = "com.android.settings";
    run(&adb, &serial, &["dumpsys", "battery", "unplug"]).await;
    run(&adb, &serial, &["am", "set-inactive", pkg, "true"]).await;
    let idle = run(&adb, &serial, &["am", "get-inactive", pkg]).await;
    run(&adb, &serial, &["am", "set-inactive", pkg, "false"]).await;
    let active = run(&adb, &serial, &["am", "get-inactive", pkg]).await;
    run(&adb, &serial, &["dumpsys", "battery", "reset"]).await;
    assert!(idle.lines().any(|l| l.trim() == "Idle=true"), "{idle:?}");
    assert!(
        active.lines().any(|l| l.trim() == "Idle=false"),
        "{active:?}"
    );
}

/// App Links (spec D17.2): `pm get-app-links` on an Android 12 or later
/// image, with the command line the core sends, answers a "Domain
/// verification state:" block the parser reads, or nothing for a package
/// without web domains. Set `AEMU_LIVE_APP_LINKS_PACKAGE` to an installed
/// app that declares links (such as Allsafe) to see states.
#[tokio::test]
#[ignore = "needs a running Android 12+ device; see the module docs"]
async fn live_app_links_state() {
    let (bin, port, serial) = match settings() {
        Ok(s) => s,
        Err(name) => {
            eprintln!("live_app_links_state skipped: set {name}");
            return;
        }
    };
    let adb = Adb::new(bin.into(), port, Vec::new());
    let pkg = std::env::var("AEMU_LIVE_APP_LINKS_PACKAGE")
        .unwrap_or_else(|_| "com.android.settings".to_owned());
    let argv = get_app_links_argv(&pkg).expect("a package name");
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    let out = run(&adb, &serial, &words).await;
    assert!(
        out.trim().is_empty() || has_app_links_header(&out),
        "{out:?}"
    );
    // Every state read is one the parser knows or keeps as plain text.
    for (domain, state) in parse_app_links(&out) {
        assert!(!domain.is_empty());
        assert!(!state.explain().is_empty());
    }
}

/// The UI dump (spec D14.1, L14): the dump script with the command line the
/// core sends prints the screen's XML (or `uiautomator`'s failure after the
/// marker), leaves no file behind, and `dumpsys window windows` lists
/// window blocks. On a Research device the core adds the `su 2000` guard;
/// set `AEMU_LIVE_UI_SHELL_USER=1` to send it here too.
#[tokio::test]
#[ignore = "needs a running device; see the module docs"]
async fn live_ui_dump() {
    let (bin, port, serial) = match settings() {
        Ok(s) => s,
        Err(name) => {
            eprintln!("live_ui_dump skipped: set {name}");
            return;
        }
    };
    let adb = Adb::new(bin.into(), port, Vec::new());
    let mut argv: Vec<String> = if std::env::var_os("AEMU_LIVE_UI_SHELL_USER").is_some() {
        shell_user_prefix()
    } else {
        Vec::new()
    };
    let hex = "00000000000000a5";
    argv.extend(ui_dump_argv(hex).expect("hex"));
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    let out = adb
        .exec_out_bytes(&serial, &words, 8 << 20, Duration::from_secs(30))
        .await
        .expect("exec-out");
    let text = String::from_utf8_lossy(&out.bytes);
    match dump_result(&text) {
        Ok(xml) => assert!(xml.trim_start().starts_with("<?xml"), "{xml:?}"),
        Err(why) => eprintln!("uiautomator failed (shown as returned): {why}"),
    }
    let file = format!("/data/local/tmp/aemu-ui-{hex}.xml");
    let left = adb
        .shell(
            &serial,
            &["sh", "-c", "[ -e \"$1\" ] && echo left", "sh", &file],
        )
        .await
        .unwrap_or_default();
    assert!(!left.contains("left"), "the dump file was left behind");
    let windows = run(&adb, &serial, &DUMPSYS_WINDOWS_ARGV).await;
    assert!(!parse_windows(&windows).is_empty(), "no window blocks read");
}
