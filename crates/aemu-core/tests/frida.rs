//! Frida in the core: install, push and verify the device binaries, the
//! server's lifecycle and its exit hooks, against a fake adb whose "device"
//! keeps its state in files.
#![cfg(unix)]

mod common;

mod frida {
    use super::common::*;
    use aemu_core::*;
    use aemu_testkit::scripts::AdbRule;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    /// The fake device's answers to our Frida scripts and `adb push`. Its
    /// state lives in files in `dev`:
    /// `pushes` (one file name per push), `secures` (one version per
    /// folder fix), `corrupt-<file>` (the next check of that file reports a
    /// wrong hash), `tokens` and `ports` (one line per start; the token is
    /// read from stdin), `busy` (that many starts die at once: the port is
    /// taken), `state` (`ours` or `dead`: a server of ours, by its pid
    /// file), `stops` (one line per stop), `stop-delay` (seconds a stop
    /// takes: then it reports `killed`), `runs` (`run <id>` lines left on
    /// the device) and `run-stops` (one id per run stop). `hold-start`
    /// holds a start before the server comes up, and
    /// `hold-health` holds every health check (each writes `*-held` while
    /// it waits).
    ///
    /// After the fake's prelude a device command's words are in `$@`:
    /// `-P <port> -s <serial> shell sh -c <script> sh <$1> <$2>`, so the
    /// script's `$1` is `${10}`; for `push` the prelude has shifted the
    /// options away (`push <local> <remote>`).
    fn device_rules(dev: &Path) -> Vec<AdbRule> {
        let d = dev.display();
        let zeros = "0".repeat(64);
        vec![
            AdbRule::ok("*\"aemu-frida secure folders\"*", "ok\n")
                .then(&format!("echo \"${{10}}\" >> '{d}/secures'")),
            AdbRule::ok("*\"Checks one installed Frida binary\"*", "").then(&format!(
                r#"f='{d}'/"${{11}}"
if [ -f '{d}/corrupt-'"${{11}}" ] && [ -f "$f" ]; then rm -f '{d}/corrupt-'"${{11}}"; echo 'sha {zeros}'
elif [ -f "$f" ]; then printf 'sha '; shasum -a 256 "$f" | cut -d ' ' -f 1
else echo missing; fi"#
            )),
            AdbRule::ok("*\"Starts aemu-fs\"*", "").then(&format!(
                r#"IFS= read -r tok; printf '%s\n' "$tok" >> '{d}/tokens'; echo "${{11}}" >> '{d}/ports'
while [ -f '{d}/hold-start' ]; do : > '{d}/start-held'; sleep 0.05; done
n=$(cat '{d}/busy' 2>/dev/null || echo 0)
if [ "$n" -gt 0 ]; then echo $((n - 1)) > '{d}/busy'; echo dead > '{d}/state'; else echo ours > '{d}/state'; fi
echo "${{11}}" > '{d}/port'; echo started 4242"#
            )),
            AdbRule::ok("*\"Reports on the frida-server of this app\"*", "").then(&format!(
                r#"while [ -f '{d}/hold-health' ]; do : > '{d}/health-held'; sleep 0.05; done
if [ ! -f '{d}/state' ]; then echo 'pid none'; else
echo 'pid 4242'; s=$(cat '{d}/state'); p=$(cat '{d}/port'); echo "state $s"
if [ "$s" = ours ]; then echo "listen 127.0.0.1:$p"; fi
echo tcp
printf '   0: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0\n' "$p"
echo end; fi"#
            )),
            AdbRule::ok("*\"Stops the frida-server of this app\"*", "").then(&format!(
                r#"echo x >> '{d}/stops'
w=$(cat '{d}/stop-delay' 2>/dev/null || echo 0); sleep "$w"
if [ -f '{d}/state' ]; then rm -f '{d}/state'; if [ "$w" != 0 ]; then echo killed; else echo stopped; fi
else echo 'pid none'; fi; echo end"#
            )),
            AdbRule::ok("*\"aemu-frida run list\"*", "")
                .then(&format!("cat '{d}/runs' 2>/dev/null; echo end")),
            AdbRule::ok("*\"Stops one injection run\"*", "stopped\nend\n")
                .then(&format!("echo \"${{10}}\" >> '{d}/run-stops'")),
            // Last: script comments may say " push ".
            AdbRule::ok("*\" push \"*", "").then(&format!(
                r#"cp "$2" '{d}'/"$(basename "$2")" && basename "$2" >> '{d}/pushes'"#
            )),
        ]
    }

    /// Frida's two binaries for arm64, installed in the harness's SDK.
    fn plant_frida(h: &Harness) {
        for (tool, file) in [("server", "aemu-fs"), ("inject", "aemu-fi")] {
            let dir = h.paths.sdk.join(format!("frida/{tool}/android-arm64"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(file), format!("fake {file} binary")).unwrap();
            std::fs::write(
                dir.join(aemu_sdk::MARKER_FILE),
                format!("path = \"frida;{tool};android-arm64\"\nrevision = \"{FRIDA_VERSION}\"\n"),
            )
            .unwrap();
        }
    }

    /// A running Research device with Frida installed on the host and the
    /// fake device of [`device_rules`] in `<tmp>/dev` (`prepare` may put
    /// files there first).
    fn frida_device(prepare: impl FnOnce(&Path)) -> (Harness, String, PathBuf) {
        let mut h = Harness::new();
        let dev = h.tmp.path().join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        prepare(&dev);
        h.with_adb(&device_rules(&dev));
        plant_frida(&h);
        let id = h.running(DeviceKind::Research);
        (h, id, dev)
    }

    fn lines(dev: &Path, file: &str) -> Vec<String> {
        std::fs::read_to_string(dev.join(file))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Waits until `file` in `dev` has at least `n` lines.
    fn wait_lines(dev: &Path, file: &str, n: usize) -> Vec<String> {
        let deadline = Instant::now() + WAIT;
        loop {
            let l = lines(dev, file);
            if l.len() >= n || Instant::now() > deadline {
                return l;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_view(h: &mut Harness, id: &str, pred: impl Fn(&FridaView) -> bool) -> FridaView {
        let want = id.to_owned();
        match h.wait_for(
            "a Frida view",
            |e| matches!(e, Event::Frida { device, view } if *device == want && pred(view)),
        ) {
            Event::Frida { view, .. } => view,
            _ => unreachable!(),
        }
    }

    /// The newest view of `id` received so far.
    fn last_view(h: &Harness, id: &str) -> FridaView {
        h.seen
            .iter()
            .rev()
            .find_map(|e| match e {
                Event::Frida { device, view } if device == id => Some(view.clone()),
                _ => None,
            })
            .unwrap()
    }

    fn running(v: &FridaView) -> Option<u16> {
        match v.server {
            ServerHealth::Running { port, .. } => Some(port),
            _ => None,
        }
    }

    fn start(h: &mut Harness, id: &str) -> u16 {
        h.send(Command::Frida(FridaCommand::StartServer(id.to_owned())));
        let v = wait_view(h, id, |v| running(v).is_some());
        running(&v).unwrap()
    }

    fn stop(h: &mut Harness, id: &str) {
        h.send(Command::Frida(FridaCommand::StopServer(id.to_owned())));
        wait_view(h, id, |v| v.server == ServerHealth::Stopped);
    }

    fn device_error(h: &mut Harness, id: &str, title_part: &str) -> UserError {
        match h.wait_tool(
            id,
            |u| matches!(u, ToolUpdate::Failed(e) if e.title.contains(title_part)),
        ) {
            ToolUpdate::Failed(e) => e,
            _ => unreachable!(),
        }
    }

    fn adb_text(h: &Harness) -> String {
        std::fs::read_to_string(&h.adb_log).unwrap_or_default()
    }

    #[test]
    fn play_store_device_is_refused_with_reason() {
        let mut h = Harness::new();
        let dev = h.tmp.path().join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        h.with_adb(&device_rules(&dev));
        plant_frida(&h);
        let id = h.running(DeviceKind::PlayStore);
        for cmd in [
            FridaCommand::StartServer(id.clone()),
            FridaCommand::Install { device: id.clone() },
        ] {
            h.send(Command::Frida(cmd));
            let e = device_error(&mut h, &id, "Frida");
            assert_eq!(e.next_step, FRIDA_NEEDS_ROOT);
            let v = wait_view(&mut h, &id, |_| true);
            assert_eq!(v.support, Err(FRIDA_NEEDS_ROOT.to_owned()));
            assert_eq!(v.server, ServerHealth::Stopped);
        }
        h.drain(Duration::from_millis(300));
        // Root is never asked for, and nothing of Frida's runs on it (not
        // even the clean-up at device up).
        let adb = aemu_testkit::scripts::argv(&h.adb_log);
        assert!(!adb.iter().any(|a| a == "root"), "{adb:?}");
        assert!(lines(&dev, "stops").is_empty());
        assert!(lines(&dev, "pushes").is_empty());
    }

    #[test]
    fn unsupported_abi_is_refused_with_reason() {
        let mut h = Harness::new();
        let mut spec = spec_kind("Old", DeviceKind::Research);
        spec.abi = "x86".into();
        let id = aemu_avd::create_avd(&h.paths.avd_home, &spec).unwrap().id;
        plant_frida(&h);
        h.start(h.options(RUN_FOREVER));
        h.send(Command::Frida(FridaCommand::StartServer(id.clone())));
        let want = FRIDA_NO_BUILD.replace("{abi}", "x86");
        assert_eq!(want, "Frida has no Android build for x86.");
        let e = device_error(&mut h, &id, "Frida");
        assert_eq!(e.next_step, want);
        let v = wait_view(&mut h, &id, |_| true);
        assert_eq!(v.support, Err(want));
        assert_eq!(v.installed, None);
    }

    #[test]
    fn install_without_license_reports_license_needed() {
        let mut h = Harness::new();
        let id = h.create_kind("Phone", DeviceKind::Research);
        let mut opts = h.options(RUN_FOREVER);
        opts.sources = Some(vec![Box::new(aemu_sdk::FridaSource)]);
        h.start(opts);
        // The component list isn't loaded yet: Install loads it itself.
        h.send(Command::Frida(FridaCommand::Install { device: id.clone() }));
        let e = h.wait_for("the license failure", |e| {
            matches!(e, Event::ComponentProgress(ComponentEvent::Failed { path, .. })
                if path == "frida;server;android-arm64")
        });
        let Event::ComponentProgress(ComponentEvent::Failed { error, .. }) = e else {
            unreachable!()
        };
        assert_eq!(error.title, "License not accepted");
        h.drain(Duration::from_millis(500));
        // Nothing was downloaded or installed, and only one failure came.
        let failed = h
            .seen
            .iter()
            .filter(|e| matches!(e, Event::ComponentProgress(ComponentEvent::Failed { .. })))
            .count();
        assert_eq!(failed, 1, "{:#?}", h.seen);
        assert!(!h.seen.iter().any(|e| matches!(
            e,
            Event::ComponentProgress(
                ComponentEvent::Progress { .. } | ComponentEvent::Installed(_)
            )
        )));
        assert!(!h.paths.sdk.join("frida").exists());
        let v = last_view(&h, &id);
        assert_eq!(v.support, Ok(FridaAbi::Arm64));
        assert_eq!(v.installed, None);
    }

    #[test]
    fn push_verifies_hash_and_repushes_on_mismatch() {
        let (mut h, id, dev) = frida_device(|dev| {
            std::fs::write(dev.join("corrupt-aemu-fs"), "").unwrap();
        });
        start(&mut h, &id);
        let pushes = lines(&dev, "pushes");
        assert_eq!(
            pushes.iter().filter(|p| *p == "aemu-fs").count(),
            2,
            "pushed again after a wrong hash: {pushes:?}"
        );
        assert_eq!(pushes.iter().filter(|p| *p == "aemu-fi").count(), 1);
        for (tool, file) in [("server", "aemu-fs"), ("inject", "aemu-fi")] {
            let host = h
                .paths
                .sdk
                .join(format!("frida/{tool}/android-arm64"))
                .join(file);
            assert_eq!(
                std::fs::read(dev.join(file)).unwrap(),
                std::fs::read(host).unwrap()
            );
        }
        // The folders are made root's own before every push and after it.
        let secures = lines(&dev, "secures");
        assert!(secures.len() >= 4, "{secures:?}");
        assert!(secures.iter().all(|v| v == FRIDA_VERSION));
        let v = last_view(&h, &id);
        assert!(v.on_device);
        assert_eq!(v.installed.as_deref(), Some(FRIDA_VERSION));
        assert_eq!(v.support, Ok(FridaAbi::Arm64));
        // The binaries match now: a second start pushes nothing.
        stop(&mut h, &id);
        start(&mut h, &id);
        assert_eq!(lines(&dev, "pushes"), pushes);
        // The push goes to the version's folder.
        let adb = adb_text(&h);
        assert!(adb.contains(&format!("/data/local/tmp/aemu-frida/{FRIDA_VERSION}\n")));
    }

    #[test]
    fn start_uses_random_loopback_port_and_token() {
        let (mut h, id, dev) = frida_device(|_| {});
        let port = start(&mut h, &id);
        assert!((20000..=32767).contains(&port), "{port}");
        assert_eq!(lines(&dev, "ports"), [port.to_string()]);
        let tokens = lines(&dev, "tokens");
        assert_eq!(tokens.len(), 1);
        let token = tokens[0].clone();
        assert_eq!(token.len(), 32);
        assert!(
            token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        // The token reached the device on stdin, never in adb's arguments.
        assert!(!adb_text(&h).contains(&token));

        h.send(Command::Frida(FridaCommand::CopyServerAccess(id.clone())));
        let Event::CopySecret { text, note } = h.wait_for("the server access", |e| {
            matches!(e, Event::CopySecret { .. })
        }) else {
            unreachable!()
        };
        assert_eq!(note, "Server access copied");
        assert_eq!(format!("{text:?}"), "[secret]");
        let text = text.expose().to_owned();
        assert!(
            text.contains(&format!("ADB_SERVER_SOCKET=tcp:127.0.0.1:{}", h.adb_port)),
            "{text}"
        );
        assert!(
            text.contains(&format!("forward tcp:0 tcp:{port}")),
            "{text}"
        );
        assert!(text.contains(&format!("--token {token}")), "{text}");

        stop(&mut h, &id);
        start(&mut h, &id);
        let tokens = lines(&dev, "tokens");
        assert_eq!(tokens.len(), 2);
        assert_ne!(tokens[0], tokens[1], "a new token for every start");
        // Stopped: nothing to copy.
        stop(&mut h, &id);
        h.send(Command::Frida(FridaCommand::CopyServerAccess(id.clone())));
        device_error(&mut h, &id, "Frida server");
    }

    #[test]
    fn port_in_use_is_retried_three_times() {
        let (mut h, id, dev) = frida_device(|dev| {
            std::fs::write(dev.join("busy"), "2").unwrap();
        });
        let port = start(&mut h, &id);
        let ports = lines(&dev, "ports");
        assert_eq!(ports.len(), 3, "{ports:?}");
        assert_eq!(ports.last(), Some(&port.to_string()));
        // A new port each time.
        let mut unique = ports.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 3, "{ports:?}");
        stop(&mut h, &id);

        // Three starts that all die: it gives up.
        std::fs::write(dev.join("busy"), "3").unwrap();
        h.send(Command::Frida(FridaCommand::StartServer(id.clone())));
        let e = device_error(&mut h, &id, "Couldn't start the Frida server");
        assert!(e.details.contains("3"), "{e:?}");
        assert_eq!(lines(&dev, "ports").len(), 6);
        let v = wait_view(&mut h, &id, |_| true);
        assert!(running(&v).is_none(), "{v:?}");
    }

    #[test]
    fn health_turns_unhealthy_when_process_dies() {
        let (mut h, id, dev) = frida_device(|_| {});
        start(&mut h, &id);
        h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
        wait_view(&mut h, &id, |v| running(v).is_some());
        std::fs::write(dev.join("state"), "dead\n").unwrap();
        h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
        let v = wait_view(&mut h, &id, |v| running(v).is_none());
        assert_eq!(v.server, ServerHealth::Unhealthy(SERVER_ENDED.to_owned()));
        // It can still be stopped.
        stop(&mut h, &id);
    }

    #[test]
    fn stop_kills_then_kill_9_after_3_s() {
        let (mut h, id, dev) = frida_device(|_| {});
        start(&mut h, &id);
        let before = lines(&dev, "stops").len();
        // The device's stop script waits 3 s before kill -9.
        std::fs::write(dev.join("stop-delay"), "3.2").unwrap();
        let t = Instant::now();
        stop(&mut h, &id);
        assert!(t.elapsed() >= Duration::from_secs(3));
        assert_eq!(lines(&dev, "stops").len(), before + 1);
        assert!(!dev.join("state").exists());
        let adb = adb_text(&h);
        assert!(adb.contains("kill -9 \"$1\""), "the stop script's kill -9");
        assert!(adb.contains("for t in 1 2 3 4 5 6; do"));
    }

    #[test]
    fn device_gone_stops_server_and_runs() {
        let (mut h, id, _dev) = frida_device(|_| {});
        start(&mut h, &id);
        // The emulator dies under us.
        let pid = h.emulator_pid(&id);
        std::process::Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status()
            .unwrap();
        let v = wait_view(&mut h, &id, |v| v.server == ServerHealth::Stopped);
        assert!(v.runs.is_empty());
        assert!(!v.on_device);
        h.wait_state(&id, |s| !matches!(s, RunState::Running));
        // Its token is gone with it.
        h.send(Command::Frida(FridaCommand::CopyServerAccess(id.clone())));
        device_error(&mut h, &id, "Frida server");
    }

    #[test]
    fn window_close_stops_server() {
        let (mut h, id, dev) = frida_device(|dev| {
            std::fs::write(dev.join("runs"), "").unwrap();
        });
        start(&mut h, &id);
        let before = lines(&dev, "stops").len();
        h.send(Command::CloseStream(id.clone()));
        wait_view(&mut h, &id, |v| v.server == ServerHealth::Stopped);
        assert_eq!(wait_lines(&dev, "stops", before + 1).len(), before + 1);
        assert!(!dev.join("state").exists());
    }

    #[test]
    fn quit_stops_every_server_within_the_limit() {
        let (mut h, first, dev) = frida_device(|_| {});
        let second = h.create_kind("Tablet", DeviceKind::Research);
        h.send(Command::StartDevice {
            id: second.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        h.wait_state(&second, |s| *s == RunState::Running);
        start(&mut h, &first);
        start(&mut h, &second);
        let before = lines(&dev, "stops").len();
        // Every stop hangs on the device.
        std::fs::write(dev.join("stop-delay"), "20").unwrap();
        let t = Instant::now();
        h.quit(false);
        let took = t.elapsed();
        // The 3 s limit plus a margin for the rest of quit: a doubled
        // limit would not fit.
        assert!(took < Duration::from_millis(5500), "{took:?}");
        assert_eq!(
            wait_lines(&dev, "stops", before + 2).len(),
            before + 2,
            "both servers"
        );
    }

    /// Waits until `file` exists in `dev`.
    fn wait_file(dev: &Path, file: &str) {
        let deadline = Instant::now() + WAIT;
        while !dev.join(file).exists() {
            assert!(Instant::now() < deadline, "{file} never appeared");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    // These two use real time: the core runs on its own runtime thread,
    // which a test can't pause; the fake device holds the start instead.

    #[test]
    fn window_close_during_start_stops_the_new_server() {
        let (mut h, id, dev) = frida_device(|dev| {
            std::fs::write(dev.join("hold-start"), "").unwrap();
        });
        h.send(Command::Frida(FridaCommand::StartServer(id.clone())));
        // The start is under way; its server isn't up yet.
        wait_file(&dev, "start-held");
        let before = lines(&dev, "stops").len();
        h.send(Command::CloseStream(id.clone()));
        // The window's stop finds nothing yet.
        wait_lines(&dev, "stops", before + 1);
        assert!(!dev.join("state").exists());
        std::fs::remove_file(dev.join("hold-start")).unwrap();
        // The start finishes after the window is gone: it stops what it made.
        wait_lines(&dev, "stops", before + 2);
        // (The fake logs the stop before it removes the state.)
        let deadline = Instant::now() + WAIT;
        while dev.join("state").exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!dev.join("state").exists(), "the new server was stopped");
        h.drain(Duration::from_millis(500));
        let v = last_view(&h, &id);
        assert_eq!(v.server, ServerHealth::Stopped, "{v:?}");
        assert!(
            !h.seen.iter().any(|e| matches!(e, Event::Frida { view, .. }
                if running(view).is_some())),
            "never reported running"
        );
        h.send(Command::Frida(FridaCommand::CopyServerAccess(id.clone())));
        device_error(&mut h, &id, "Frida server");
    }

    #[test]
    fn quit_timeout_does_not_orphan_a_late_start() {
        let (mut h, id, dev) = frida_device(|_| {});
        // The start is past its start script (the server is recorded) and
        // stuck in its health check beyond the quit limit.
        std::fs::write(dev.join("hold-health"), "").unwrap();
        h.send(Command::Frida(FridaCommand::StartServer(id.clone())));
        wait_file(&dev, "health-held");
        assert!(dev.join("state").exists());
        let before = lines(&dev, "stops").len();
        let t = Instant::now();
        h.quit(false);
        let took = t.elapsed();
        assert!(took < Duration::from_millis(5500), "{took:?}");
        // Quit stopped the server without waiting for the stuck start.
        assert_eq!(lines(&dev, "stops").len(), before + 1);
        assert!(!dev.join("state").exists(), "no orphaned server");
        let _ = std::fs::remove_file(dev.join("hold-health"));
    }

    #[test]
    fn stale_pid_file_is_cleaned_at_device_up() {
        let (mut h, id, dev) = frida_device(|dev| {
            // A server and two runs of an earlier app run.
            std::fs::write(dev.join("state"), "ours\n").unwrap();
            std::fs::write(dev.join("port"), "23456\n").unwrap();
            std::fs::write(dev.join("runs"), "run 3\nrun 7\n").unwrap();
        });
        assert_eq!(wait_lines(&dev, "stops", 1).len(), 1);
        let mut stopped = wait_lines(&dev, "run-stops", 2);
        stopped.sort();
        assert_eq!(stopped, ["3", "7"]);
        let deadline = Instant::now() + WAIT;
        while dev.join("state").exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!dev.join("state").exists(), "the stale server was killed");
        // A start afterwards works as usual, and cleans up no more.
        start(&mut h, &id);
        assert_eq!(lines(&dev, "stops").len(), 1);
    }

    /// Every tracing event of the test binary, as text.
    fn captured_logs() -> Arc<Mutex<String>> {
        static LOGS: OnceLock<Arc<Mutex<String>>> = OnceLock::new();
        LOGS.get_or_init(|| {
            let logs = Arc::new(Mutex::new(String::new()));
            let _ = tracing::subscriber::set_global_default(Capture(logs.clone()));
            logs
        })
        .clone()
    }

    struct Capture(Arc<Mutex<String>>);

    struct Text<'a>(&'a mut String);

    impl tracing::field::Visit for Text<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write;
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            let mut text = String::new();
            span.record(&mut Text(&mut text));
            self.0.lock().unwrap().push_str(&text);
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            let mut text = String::new();
            values.record(&mut Text(&mut text));
            self.0.lock().unwrap().push_str(&text);
        }
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut text = String::new();
            event.record(&mut Text(&mut text));
            text.push('\n');
            self.0.lock().unwrap().push_str(&text);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn token_never_in_events_or_logs() {
        let logs = captured_logs();
        let (mut h, id, dev) = frida_device(|dev| {
            std::fs::write(dev.join("busy"), "1").unwrap();
        });
        start(&mut h, &id);
        h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
        wait_view(&mut h, &id, |_| true);
        std::fs::write(dev.join("state"), "dead\n").unwrap();
        h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
        wait_view(&mut h, &id, |v| running(v).is_none());
        stop(&mut h, &id);
        // A start that fails, then one that works and ends with the window.
        std::fs::write(dev.join("busy"), "3").unwrap();
        h.send(Command::Frida(FridaCommand::StartServer(id.clone())));
        device_error(&mut h, &id, "Couldn't start");
        start(&mut h, &id);
        // The user's explicit copy: the token is in the secret only.
        h.send(Command::Frida(FridaCommand::CopyServerAccess(id.clone())));
        let copied = match h.wait_for("the copy", |e| matches!(e, Event::CopySecret { .. })) {
            Event::CopySecret { text, .. } => text.expose().to_owned(),
            _ => unreachable!(),
        };
        h.send(Command::CloseStream(id.clone()));
        wait_view(&mut h, &id, |v| v.server == ServerHealth::Stopped);
        h.quit(false);

        let tokens = lines(&dev, "tokens");
        assert!(tokens.last().is_some_and(|t| copied.contains(t.as_str())));
        assert_eq!(tokens.len(), 6, "{tokens:?}");
        let events: Vec<String> = h.seen.iter().map(|e| format!("{e:?} {e:#?}")).collect();
        let adb = adb_text(&h);
        let logs = logs.lock().unwrap().clone();
        assert!(logs.contains("is running"), "the capture works");
        for token in &tokens {
            assert_eq!(token.len(), 32);
            for e in &events {
                assert!(!e.contains(token.as_str()), "an event holds the token: {e}");
            }
            assert!(
                !adb.contains(token.as_str()),
                "adb's arguments hold the token"
            );
            assert!(!logs.contains(token.as_str()), "the log holds the token");
        }
    }
}
