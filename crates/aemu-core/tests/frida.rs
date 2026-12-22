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

    /// How long quit may take: Frida's 3 s limit, up to 2.5 s waiting for
    /// the adb child reapers, and 1.5 s for the rest. A doubled limit (6 s)
    /// with the reaper wait doesn't fit.
    const QUIT_BOUND: Duration = Duration::from_millis(7000);

    /// The fake device's answers to our Frida scripts and `adb push`. Its
    /// state lives in files in `dev`:
    /// `pushes` (one file name per push), `secures` (one version per
    /// folder fix), `corrupt-<file>` (the next check of that file reports a
    /// wrong hash), `tokens` and `ports` (one line per start; the token is
    /// read from stdin), `busy` (that many starts die at once: the port is
    /// taken), `state` (`ours` or `dead`: a server of ours, by its pid
    /// file), `stops` (one line per stop), `stop-delay` (seconds a stop
    /// takes: then it reports `killed`), `runs` (`run <id>` lines left on
    /// the device; `run-list-fail` makes the list fail) and `run-stops` (one id per run stop; `run-foreign`
    /// makes that many stops report `state foreign`). A run's script is
    /// pushed as `<id>.js` and checked (`run-secures`; `run-secure-fail`
    /// refuses it), its stop or `run-unlinks` removes it. `hold-start`
    /// holds a start before the server comes up, and
    /// `hold-health` holds every health check (each writes `*-held` while
    /// it waits). A run prints `inject-out` with `@NONCE@` replaced by the
    /// nonce packed in its script (a custom script run's; empty otherwise),
    /// so the fake can send that run's own events.
    ///
    /// After the fake's prelude a device command's words are in `$@`:
    /// `-P <port> -s <serial> shell sh -c <script> sh <$1> <$2>`, so the
    /// script's `$1` is `${10}`; for `push` the prelude has shifted the
    /// options away (`push <local> <remote>`).
    fn device_rules(dev: &Path) -> Vec<AdbRule> {
        let d = dev.display();
        let zeros = "0".repeat(64);
        vec![
            // `pm path <pkg>`: installed unless `missing-<pkg>` exists.
            AdbRule::ok("*\"'pm' 'path'\"*", "").then(&format!(
                r#"for a; do p=$a; done
if [ -f '{d}'/"missing-$p" ]; then :; else echo "package:/data/app/$p/base.apk"; fi"#
            )),
            // `pidof <pkg>`: the contents of `pid-<pkg>`, else exit 1
            // (not running), as `pidof` does.
            AdbRule::ok("*\"'pidof'\"*", "").then(&format!(
                r#"for a; do p=$a; done
if [ -f '{d}'/"pid-$p" ]; then cat '{d}'/"pid-$p"; else exit 1; fi"#
            )),
            // `am force-stop <pkg>`.
            AdbRule::ok("*\"'am' 'force-stop'\"*", "")
                .then(&format!(r#"for a; do p=$a; done; echo "$p" >> '{d}/force-stops'"#)),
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
if [ -f '{d}/check-running' ] && [ "$(cat '{d}/state' 2>/dev/null)" = ours ]; then echo 'error running'; exit 69; fi
n=$(cat '{d}/busy' 2>/dev/null || echo 0)
if [ "$n" -gt 0 ]; then echo $((n - 1)) > '{d}/busy'; echo dead > '{d}/state'; else echo ours > '{d}/state'; fi
echo "${{11}}" > '{d}/port'
[ -f '{d}/start-hang' ] && sleep 30
[ -f '{d}/start-stray' ] && echo 'WARNING: linker: unused DT entry' >&2
echo started 4242"#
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
                .then(&format!("if [ -f '{d}/run-list-fail' ]; then echo 'error folder'; else cat '{d}/runs' 2>/dev/null; echo end; fi")),
            // Before the inject wrapper's rule: this script names the
            // wrapper's marker line.
            AdbRule::ok("*\"Stops one injection run\"*", "").then(&format!(
                r#"while [ -f '{d}/run-stop-hold' ]; do : > '{d}/run-stop-held'; sleep 0.05; done
echo "${{10}}" >> '{d}/run-stops'
n=$(cat '{d}/run-foreign' 2>/dev/null || echo 0)
if [ "$n" -gt 0 ]; then echo $((n - 1)) > '{d}/run-foreign'; echo 'state foreign'; echo end; exit 0; fi
rm -f '{d}'/"${{10}}".js; : > '{d}'/stop-"${{10}}"; echo stopped; echo end"#
            )),
            AdbRule::ok("*\"aemu-frida run script secure\"*", "").then(&format!(
                r#"while [ -f '{d}/hold-secure' ]; do : > '{d}/secure-held'; sleep 0.05; done
echo "${{10}}" >> '{d}/run-secures'
if [ -f '{d}/run-secure-fail' ]; then echo 'error owner'; elif [ -f '{d}'/"${{10}}".js ]; then echo ok; else echo 'error file'; fi"#
            )),
            AdbRule::ok("*\"aemu-frida run script remove\"*", "").then(&format!(
                r#"echo "${{10}}" >> '{d}/run-unlinks'; rm -f '{d}'/"${{10}}".js; echo ok"#
            )),
            // A run: `inject-out` is printed first; with `inject-code` the
            // app closes at once with that exit code, with `inject-exit`
            // with 0; otherwise it runs until the run's stop script touches
            // `stop-<id>`, then prints `inject-tail` a moment later (as
            // frida-inject flushes what it holds when told to stop) and
            // ends. Under a pty (`shell -t -t`: two more words before the
            // device's) the words are shifted back first.
            AdbRule::ok("*\"aemu-frida inject wrapper\"*", "").then(&format!(
                r#"[ "$6" = -t ] && shift 2
id="${{11}}"; echo "$id ${{12}} ${{13}}" >> '{d}/injects'; echo $$ > '{d}'/inject-pid-"$id"
[ -f '{d}'/"$id".js ] || {{ echo 'error script'; exit 66; }}
n=$(sed -n 's/.*setNonce("\([0-9a-f]\{{32\}}\)").*/\1/p' '{d}'/"$id".js | head -n 1)
[ -f '{d}/inject-out' ] && sed "s/@NONCE@/$n/g" '{d}/inject-out'
[ -f '{d}/inject-err' ] && {{ cat '{d}/inject-err' >&2; exit 4; }}
[ -f '{d}/inject-code' ] && exit "$(cat '{d}/inject-code')"
[ -f '{d}/inject-exit' ] && exit 0
while [ ! -f '{d}'/stop-"$id" ]; do sleep 0.05; done
[ -f '{d}/inject-tail' ] && {{ sleep 0.3; cat '{d}/inject-tail'; }}
exit 0"#
            )),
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

    /// Waits for the device's error notice whose title has `title_part`
    /// (an Unpin's names its app).
    fn device_error(h: &mut Harness, id: &str, title_part: &str) -> UserError {
        match h.wait_tool(id, |u| match u {
            ToolUpdate::Failed(e) | ToolUpdate::UnpinFailed { error: e, .. } => {
                e.title.contains(title_part)
            }
            _ => false,
        }) {
            ToolUpdate::Failed(e) | ToolUpdate::UnpinFailed { error: e, .. } => e,
            _ => unreachable!(),
        }
    }

    fn adb_text(h: &Harness) -> String {
        std::fs::read_to_string(&h.adb_log).unwrap_or_default()
    }

    /// A store command with a request id is answered with that id: the
    /// saved script's facts, or why it was refused (our words, never the
    /// text), so the window that asked can tell its own answer apart.
    #[test]
    fn script_requests_are_answered_with_their_id() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        h.send(Command::ScriptsRequest {
            request: 7,
            cmd: ScriptCommand::Create {
                hint: "probe".into(),
                text: "x();".into(),
            },
        });
        let done = h.wait_for("the create's answer", |e| {
            matches!(e, Event::ScriptDone { request: 7, .. })
        });
        let Event::ScriptDone {
            result: Ok(info), ..
        } = done
        else {
            panic!("{done:?}");
        };
        assert_eq!(info.name, "probe");
        assert_eq!(info.sha256, sha256_hex(b"x();"));
        h.send(Command::ScriptsRequest {
            request: 8,
            cmd: ScriptCommand::Save {
                name: "../bad".into(),
                text: "SECRET-MARKER".into(),
            },
        });
        let done = h.wait_for("the refusal", |e| {
            matches!(e, Event::ScriptDone { request: 8, .. })
        });
        let Event::ScriptDone {
            result: Err(why), ..
        } = done
        else {
            panic!("{done:?}");
        };
        assert!(why.title.starts_with("Couldn't save"), "{why:?}");
        assert!(!format!("{why:?}").contains("SECRET-MARKER"));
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
    fn play_store_bypass_is_refused_with_reason() {
        let mut h = Harness::new();
        let dev = h.tmp.path().join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        h.with_adb(&device_rules(&dev));
        plant_frida(&h);
        let id = h.running(DeviceKind::PlayStore);
        for parts in [
            vec![BypassPart::Root],
            vec![BypassPart::Screenshots],
            vec![BypassPart::Unpin, BypassPart::Root],
        ] {
            h.send(Command::Frida(FridaCommand::Bypass {
                device: id.clone(),
                package: "com.example.app".into(),
                parts,
            }));
            let e = device_error(&mut h, &id, "Frida");
            assert_eq!(e.next_step, FRIDA_NEEDS_ROOT);
        }
        h.drain(Duration::from_millis(300));
        // The app is never touched and nothing is pushed or run.
        assert!(lines(&dev, "force-stops").is_empty());
        assert!(lines(&dev, "pushes").is_empty());
        assert!(lines(&dev, "injects").is_empty());
    }

    /// M7 T26: the Flutter TLS part, alone or with others, is for Research
    /// devices only, as every bypass part is.
    #[test]
    fn flutter_part_research_only() {
        let mut h = Harness::new();
        let dev = h.tmp.path().join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        h.with_adb(&device_rules(&dev));
        plant_frida(&h);
        let id = h.running(DeviceKind::PlayStore);
        for parts in [
            vec![BypassPart::Flutter],
            vec![BypassPart::Unpin, BypassPart::Flutter],
        ] {
            h.send(Command::Frida(FridaCommand::Bypass {
                device: id.clone(),
                package: "com.example.app".into(),
                parts,
            }));
            let e = device_error(&mut h, &id, "Frida");
            assert_eq!(e.next_step, FRIDA_NEEDS_ROOT);
        }
        h.drain(Duration::from_millis(300));
        assert!(lines(&dev, "force-stops").is_empty());
        assert!(lines(&dev, "pushes").is_empty());
        assert!(lines(&dev, "injects").is_empty());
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
        // Nothing was downloaded or installed, and each package ended once
        // (the window waits for both), with the same error.
        let failed: Vec<(&str, &str)> = h
            .seen
            .iter()
            .filter_map(|e| match e {
                Event::ComponentProgress(ComponentEvent::Failed { path, error }) => {
                    Some((path.as_str(), error.title.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            failed,
            [
                ("frida;server;android-arm64", "License not accepted"),
                ("frida;inject;android-arm64", "License not accepted"),
            ],
            "{:#?}",
            h.seen
        );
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

    /// Frida's packages as a source that isn't the pinned one: their
    /// archives point at this computer, so the install pipeline refuses
    /// them before any download (nothing ever leaves the computer).
    struct LocalFrida;

    impl ComponentSource for LocalFrida {
        fn name(&self) -> &str {
            "frida-local"
        }
        fn provides_frida(&self) -> bool {
            true
        }
        fn fetch<'a>(
            &'a self,
            _c: &'a reqwest::Client,
        ) -> futures::future::BoxFuture<'a, Result<aemu_sdk::Repository, aemu_sdk::SdkError>>
        {
            let package = |tool: FridaTool| aemu_sdk::RemotePackage {
                path: frida_package_path(tool, FridaAbi::Arm64),
                display_name: "Frida".into(),
                revision: Revision {
                    major: 17,
                    minor: 32,
                    micro: 1,
                    ..Default::default()
                },
                channel: Channel::Stable,
                license_ref: Some(FRIDA_LICENSE_ID.into()),
                dependencies: vec![],
                archives: vec![aemu_sdk::Archive {
                    host_os: None,
                    host_arch: None,
                    size: 10,
                    checksum: aemu_sdk::Checksum::sha256(&"a".repeat(64)).unwrap(),
                    format: aemu_sdk::ArchiveFormat::Xz {
                        file_name: tool.file_name().to_string(),
                    },
                    url: "http://127.0.0.1:9/frida.xz".into(),
                }],
                sys_img: None,
                obsolete: false,
            };
            let repo = aemu_sdk::Repository {
                licenses: vec![License {
                    id: FRIDA_LICENSE_ID.into(),
                    text: FRIDA_LICENSE_TEXT.into(),
                }],
                packages: vec![package(FridaTool::Server), package(FridaTool::Inject)],
            };
            Box::pin(async move { Ok(repo) })
        }
    }

    #[test]
    fn install_that_cannot_begin_ends_each_package() {
        let mut h = Harness::new();
        let id = h.create_kind("Phone", DeviceKind::Research);
        let mut opts = h.options(RUN_FOREVER);
        // No source offers Frida.
        opts.sources = Some(vec![]);
        h.start(opts);
        h.send(Command::Frida(FridaCommand::Install { device: id.clone() }));
        h.wait_for("the second package's end", |e| {
            matches!(e, Event::ComponentProgress(ComponentEvent::Failed { path, .. })
                if path == "frida;inject;android-arm64")
        });
        let failed: Vec<(&str, &str)> = h
            .seen
            .iter()
            .filter_map(|e| match e {
                Event::ComponentProgress(ComponentEvent::Failed { path, error }) => {
                    Some((path.as_str(), error.title.as_str()))
                }
                _ => None,
            })
            .collect();
        let title = "Frida isn't offered for this device";
        assert_eq!(
            failed,
            [
                ("frida;server;android-arm64", title),
                ("frida;inject;android-arm64", title),
            ]
        );
    }

    #[test]
    fn accept_and_install_records_the_license_before_installing() {
        let mut h = Harness::new();
        let id = h.create_kind("Phone", DeviceKind::Research);
        let mut opts = h.options(RUN_FOREVER);
        opts.sources = Some(vec![Box::new(LocalFrida)]);
        h.start(opts);
        let license = License {
            id: FRIDA_LICENSE_ID.into(),
            text: FRIDA_LICENSE_TEXT.into(),
        };
        let store = aemu_sdk::LicenseStore::new(&h.paths.sdk);
        assert!(!store.is_accepted(&license));
        // The component list isn't loaded yet: the command loads it, then
        // records the user's acceptance, then installs.
        h.send(Command::Frida(FridaCommand::AcceptAndInstall {
            device: id.clone(),
        }));
        let e = h.wait_for("the install's end", |e| {
            matches!(e, Event::ComponentProgress(ComponentEvent::Failed { path, .. })
                if path.starts_with("frida;"))
                || matches!(e, Event::InstallRejected { .. })
        });
        assert!(store.is_accepted(&license));
        // The install got past the license (and was refused for the
        // unpinned archive, before any download).
        let title = match e {
            Event::ComponentProgress(ComponentEvent::Failed { error, .. })
            | Event::InstallRejected { error, .. } => error.title,
            _ => unreachable!(),
        };
        assert_ne!(title, "License not accepted");
        assert!(!h.paths.sdk.join("frida").join("server").exists());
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

    /// A Frida device whose server start script may take at most
    /// `start_timeout`.
    fn frida_device_timed(start_timeout: Duration) -> (Harness, String, PathBuf) {
        let mut h = Harness::new();
        h.frida_start_timeout = start_timeout;
        let dev = h.tmp.path().join("dev");
        std::fs::create_dir_all(&dev).unwrap();
        h.with_adb(&device_rules(&dev));
        plant_frida(&h);
        let id = h.running(DeviceKind::Research);
        h.drain(Duration::from_millis(300));
        (h, id, dev)
    }

    /// Waits for the device's next error notice.
    fn any_device_error(h: &mut Harness, id: &str) -> UserError {
        match h.wait_tool(id, |u| matches!(u, ToolUpdate::Failed(_))) {
            ToolUpdate::Failed(e) => e,
            _ => unreachable!(),
        }
    }

    #[test]
    fn timed_out_start_stops_the_server() {
        let (mut h, id, dev) = frida_device_timed(Duration::from_secs(1));
        // The start script backgrounds the server, then adb hangs.
        std::fs::write(dev.join("start-hang"), "").unwrap();
        let before = lines(&dev, "stops").len();
        h.send(Command::Frida(FridaCommand::StartServer(id.clone())));
        any_device_error(&mut h, &id);
        // Our stop script ran before the failure was reported, so no
        // unrecorded server is left behind.
        assert_eq!(lines(&dev, "stops").len(), before + 1);
        assert!(!dev.join("state").exists());
        let v = wait_view(&mut h, &id, |_| true);
        assert_eq!(v.server, ServerHealth::Stopped);
    }

    #[test]
    fn unexpected_start_output_stops_the_server() {
        let (mut h, id, dev) = frida_device_timed(Duration::from_secs(15));
        // The server started, but a stray stderr line made the output
        // unreadable.
        std::fs::write(dev.join("start-stray"), "").unwrap();
        let before = lines(&dev, "stops").len();
        h.send(Command::Frida(FridaCommand::StartServer(id.clone())));
        let e = device_error(&mut h, &id, "Couldn't start the Frida server");
        assert!(e.details.contains("unexpected"), "{e:?}");
        assert_eq!(lines(&dev, "stops").len(), before + 1);
        assert!(!dev.join("state").exists());
    }

    #[test]
    fn start_replaces_an_unrecorded_server_of_ours() {
        let (mut h, id, dev) = frida_device_timed(Duration::from_secs(15));
        std::fs::write(dev.join("check-running"), "").unwrap();
        // Our aemu-fs runs on the device, but this app run never recorded
        // it (a start that failed earlier, say).
        std::fs::write(dev.join("state"), "ours\n").unwrap();
        let before = lines(&dev, "stops").len();
        let port = start(&mut h, &id);
        // Stopped once by its pid file, then started fresh.
        assert_eq!(lines(&dev, "stops").len(), before + 1);
        assert_eq!(lines(&dev, "ports").last(), Some(&port.to_string()));
        assert_eq!(
            std::fs::read_to_string(dev.join("state")).unwrap(),
            "ours\n"
        );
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
        // Within the limit (see QUIT_BOUND), not after every stop's 20 s.
        assert!(took < QUIT_BOUND, "{took:?}");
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
        assert!(took < QUIT_BOUND, "{took:?}");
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

    /// Injection runs: the script pushed owner-only, the run's events
    /// batched and rate-capped, and every way a run ends.
    mod runs {
        use super::*;

        const PKG: &str = "com.example.app";

        fn trace_line(n: usize) -> String {
            format!(
                r#"{{"type":"send","payload":{{"aemu":1,"kind":"trace","p":"crypto","api":"javax.crypto.Cipher.init","args":["AES/GCM",{n}],"ret":null,"tid":7,"ts":1700000000000}}}}"#
            )
        }

        fn unpin(h: &mut Harness, id: &str, package: &str) {
            h.send(Command::Frida(FridaCommand::Unpin {
                device: id.to_owned(),
                package: package.to_owned(),
            }));
        }

        /// The first event so far that `pred` accepts, or the next one.
        fn seen_or_wait(h: &mut Harness, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
            match h.seen.iter().find(|e| pred(e)) {
                Some(e) => e.clone(),
                None => h.wait_for(what, pred),
            }
        }

        /// Waits for a `FridaRun` update of `device` that `pred` accepts
        /// (the first one so far, if any).
        fn wait_run(
            h: &mut Harness,
            device: &str,
            what: &str,
            pred: impl Fn(&RunUpdate) -> bool,
        ) -> (RunId, RunUpdate) {
            let want = device.to_owned();
            match seen_or_wait(
                h,
                what,
                |e| matches!(e, Event::FridaRun { device, update, .. } if *device == want && pred(update)),
            ) {
                Event::FridaRun { run, update, .. } => (run, update),
                _ => unreachable!(),
            }
        }

        /// Starts an unpin run of `package` and waits until it runs and a
        /// view lists it.
        fn run_started(h: &mut Harness, id: &str, package: &str) -> RunId {
            started_by(h, id, package, |h| unpin(h, id, package))
        }

        fn trace(h: &mut Harness, id: &str, package: &str, presets: &[Preset], spawn: bool) {
            h.send(Command::Frida(FridaCommand::Trace {
                device: id.to_owned(),
                package: package.to_owned(),
                presets: presets.to_vec(),
                spawn,
            }));
        }

        /// Starts a trace run of `package` and waits until it runs.
        fn trace_started(
            h: &mut Harness,
            id: &str,
            package: &str,
            presets: &[Preset],
            spawn: bool,
        ) -> RunId {
            started_by(h, id, package, |h| trace(h, id, package, presets, spawn))
        }

        /// Sends what `start` sends and waits until a run of `package`
        /// runs and a view lists it.
        fn started_by(
            h: &mut Harness,
            id: &str,
            package: &str,
            start: impl FnOnce(&mut Harness),
        ) -> RunId {
            let before = h.seen.len();
            start(h);
            let deadline = Instant::now() + WAIT;
            loop {
                let found = h.seen.iter().skip(before).find_map(|e| match e {
                    Event::FridaRun {
                        device,
                        run,
                        update: RunUpdate::State(FridaRunState::Running),
                    } if device == id => Some(*run),
                    _ => None,
                });
                if let Some(run) = found
                    && h.seen.iter().skip(before).any(|e| {
                        matches!(e, Event::Frida { view, .. }
                            if view.runs.iter().any(|r| r.run == run
                                && r.package == package
                                && r.state == FridaRunState::Running))
                    })
                {
                    return run;
                }
                assert!(Instant::now() < deadline, "the run never started");
                h.drain(Duration::from_millis(50));
            }
        }

        /// Waits until run `run` of `id` ends; its end text.
        fn ended_of(h: &mut Harness, id: &str, run: RunId) -> String {
            let want = id.to_owned();
            match seen_or_wait(h, "the run's end", |e| {
                matches!(e, Event::FridaRun { device, run: r, update: RunUpdate::State(FridaRunState::Ended(_)) }
                    if *device == want && *r == run)
            }) {
                Event::FridaRun {
                    update: RunUpdate::State(FridaRunState::Ended(text)),
                    ..
                } => text,
                _ => unreachable!(),
            }
        }

        /// Run `run` in the newest view that lists it.
        fn run_view(h: &Harness, id: &str, run: RunId) -> RunView {
            h.seen
                .iter()
                .rev()
                .find_map(|e| match e {
                    Event::Frida { device, view } if device == id => {
                        view.runs.iter().find(|r| r.run == run).cloned()
                    }
                    _ => None,
                })
                .unwrap()
        }

        fn pid_alive(pid: &str) -> bool {
            std::process::Command::new("kill")
                .args(["-0", pid])
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }

        fn wait_dead(pid: &str) {
            let deadline = Instant::now() + WAIT;
            while pid_alive(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!pid_alive(pid), "the adb child {pid} still runs");
        }

        fn wait_gone(dev: &Path, file: &str) {
            let deadline = Instant::now() + WAIT;
            while dev.join(file).exists() {
                assert!(Instant::now() < deadline, "{file} is still there");
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn child_pid(dev: &Path, run: RunId) -> String {
            wait_lines(dev, &format!("inject-pid-{}", run.0), 1)[0].clone()
        }

        /// Waits until the view lists `run` with `state`.
        fn wait_run_state(h: &mut Harness, id: &str, run: RunId, state: FridaRunState) {
            wait_view(h, id, |v| {
                v.runs.iter().any(|r| r.run == run && r.state == state)
            });
        }

        #[test]
        fn run_pushes_script_owner_only_and_spawns() {
            let (mut h, id, dev) = frida_device(|_| {});
            let run = run_started(&mut h, &id, PKG);
            let js = format!("{}.js", run.0);
            // The script went to the run folder under its id, as given.
            assert!(lines(&dev, "pushes").contains(&js));
            assert_eq!(
                std::fs::read_to_string(dev.join(&js)).unwrap(),
                aemu_frida::unpin_bundle()
            );
            // Pushed, then made root's 0600 and checked, then spawned.
            assert_eq!(lines(&dev, "run-secures"), [run.0.to_string()]);
            // (Running is reported once adb runs; the fake logs a moment later.)
            assert_eq!(
                wait_lines(&dev, "injects", 1),
                [format!("{} -f {PKG}", run.0)]
            );
            // (The log holds one argv word per line.)
            let adb = adb_text(&h);
            let push = adb
                .find(&format!("/{js}\n/data/local/tmp/aemu-frida/run\n"))
                .unwrap();
            let secure = adb.find("# aemu-frida run script secure").unwrap();
            let inject = adb
                .find("# shellcheck shell=sh\n# aemu-frida inject wrapper")
                .unwrap();
            assert!(push < secure && secure < inject, "{push} {secure} {inject}");
            assert!(aemu_frida::RUN_SECURE_SH.contains("chmod 600"));
            assert!(aemu_frida::RUN_SECURE_SH.contains("grep -qx '0 600'"));
            let v = run_view(&h, &id, run);
            assert_eq!(v.kind, RunKind::Bypass(vec![BypassPart::Unpin]));
            assert_eq!(v.package, PKG);
            assert_eq!(v.state, FridaRunState::Running);

            // A script the device can't make root's own is never run, and
            // the pushed file is removed again.
            std::fs::write(dev.join("run-secure-fail"), "").unwrap();
            unpin(&mut h, &id, "com.example.other");
            let e = device_error(&mut h, &id, "Frida");
            assert!(e.title.contains("couldn't start"), "{e:?}");
            h.drain(Duration::from_millis(300));
            assert_eq!(lines(&dev, "injects").len(), 1);
            let secures = lines(&dev, "run-secures");
            let refused = secures.last().unwrap().clone();
            assert_ne!(refused, run.0.to_string());
            wait_gone(&dev, &format!("{refused}.js"));
        }

        #[test]
        fn fifth_run_is_refused() {
            let (mut h, id, dev) = frida_device(|_| {});
            assert_eq!(MAX_RUNS_PER_DEVICE, 4);
            let mut runs = Vec::new();
            for n in 0..MAX_RUNS_PER_DEVICE {
                runs.push(run_started(&mut h, &id, &format!("com.example.app{n}")));
            }
            unpin(&mut h, &id, "com.example.fifth");
            let e = device_error(&mut h, &id, "Frida runs");
            assert!(e.details.contains('4'), "{e:?}");
            h.drain(Duration::from_millis(300));
            assert_eq!(lines(&dev, "injects").len(), 4);
            // One stops: the fifth may start.
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run: runs[0],
            }));
            assert_eq!(ended_of(&mut h, &id, runs[0]), "Stopped");
            run_started(&mut h, &id, "com.example.fifth");
        }

        #[test]
        fn only_one_active_run_per_package_and_invalid_names_are_refused() {
            let (mut h, id, dev) = frida_device(|_| {});
            let run = run_started(&mut h, &id, PKG);
            // A second Unpin of the app replaces the run (T13): the one
            // active run is the new one. (The plain refusal "This app
            // already has a Frida run" is the lower-level check Trace
            // meets.)
            let second = run_started(&mut h, &id, PKG);
            assert_eq!(ended_of(&mut h, &id, run), "Stopped");
            assert_eq!(run_view(&h, &id, second).state, FridaRunState::Running);
            assert_eq!(wait_lines(&dev, "injects", 2).len(), 2);
            // An invalid package never reaches the device.
            unpin(&mut h, &id, "com.example;reboot");
            device_error(&mut h, &id, "package");
            h.drain(Duration::from_millis(200));
            assert_eq!(lines(&dev, "injects").len(), 2);
        }

        #[test]
        fn events_are_batched() {
            let (mut h, id, _dev) = frida_device(|dev| {
                let mut out = String::new();
                out.push_str(r#"{"type":"send","payload":{"aemu":1,"kind":"hooks","part":"unpin","hooked":["okhttp3.CertificatePinner"],"missing":["\u001b[31mTrustKit"]}}"#);
                out.push('\n');
                out.push_str(r#"{"type":"send","payload":{"aemu":1,"kind":"hit","what":"okhttp3.CertificatePinner","host":"api.example.com"}}"#);
                out.push('\n');
                out.push_str("plain console text\n");
                for n in 0..120 {
                    out.push_str(&trace_line(n));
                    out.push('\n');
                }
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            let run = run_started(&mut h, &id, PKG);
            let (_, u) = wait_run(&mut h, &id, "the unpin report", |u| {
                matches!(u, RunUpdate::Hooks { .. })
            });
            let RunUpdate::Hooks {
                hooked, missing, ..
            } = u
            else {
                unreachable!()
            };
            assert_eq!(hooked, ["okhttp3.CertificatePinner"]);
            assert_eq!(missing, ["\u{241b}[31mTrustKit"]);
            wait_run(&mut h, &id, "the hit", |u| {
                matches!(u, RunUpdate::Hit { what, host }
                    if what == "okhttp3.CertificatePinner" && host.as_deref() == Some("api.example.com"))
            });
            // All 120 events arrive, in a few batches of at most 500.
            let batches = |h: &Harness| -> Vec<usize> {
                h.seen
                    .iter()
                    .filter_map(|e| match e {
                        Event::FridaRun {
                            update: RunUpdate::Trace(events),
                            run: r,
                            ..
                        } if *r == run => Some(events.len()),
                        _ => None,
                    })
                    .collect()
            };
            let deadline = Instant::now() + WAIT;
            while batches(&h).iter().sum::<usize>() < 120 && Instant::now() < deadline {
                h.drain(Duration::from_millis(50));
            }
            let got = batches(&h);
            assert_eq!(got.iter().sum::<usize>(), 120, "{got:?}");
            assert!(got.len() <= 5, "batched: {got:?}");
            assert!(got.iter().all(|n| *n <= 500));
            let first = h
                .seen
                .iter()
                .find_map(|e| match e {
                    Event::FridaRun {
                        update: RunUpdate::Trace(events),
                        ..
                    } => events.first().cloned(),
                    _ => None,
                })
                .unwrap();
            assert_eq!(first.api, "javax.crypto.Cipher.init");
            assert_eq!(first.args, ["AES/GCM", "0"]);
            // The totals are in the view.
            h.drain(Duration::from_millis(200));
            h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
            wait_view(&mut h, &id, |_| true);
            let v = run_view(&h, &id, run);
            assert_eq!((v.events, v.hits, v.dropped), (120, 1, 0));
            assert_eq!(v.hooked, ["okhttp3.CertificatePinner"]);
            assert_eq!(v.missing.len(), 1);
        }

        #[test]
        fn host_rate_cap_counts_dropped_lines() {
            const LINES: u64 = 800;
            let (mut h, id, _dev) = frida_device(|dev| {
                let mut out = String::new();
                for n in 0..LINES {
                    out.push_str(&trace_line(n as usize));
                    out.push('\n');
                }
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            assert_eq!(HOST_LINES_PER_SECOND, 500);
            let run = run_started(&mut h, &id, PKG);
            wait_run(
                &mut h,
                &id,
                "a drop count",
                |u| matches!(u, RunUpdate::Dropped(n) if *n > 0),
            );
            h.drain(Duration::from_millis(400));
            let events: u64 = h
                .seen
                .iter()
                .filter_map(|e| match e {
                    Event::FridaRun {
                        update: RunUpdate::Trace(ev),
                        run: r,
                        ..
                    } if *r == run => Some(ev.len() as u64),
                    _ => None,
                })
                .sum();
            let dropped = h
                .seen
                .iter()
                .rev()
                .find_map(|e| match e {
                    Event::FridaRun {
                        update: RunUpdate::Dropped(n),
                        run: r,
                        ..
                    } if *r == run => Some(*n),
                    _ => None,
                })
                .unwrap();
            // Every line is either read or counted as dropped; at most the
            // cap per second is read (the fake prints them all at once).
            assert_eq!(events + dropped, LINES, "{events} + {dropped}");
            assert!(events <= 2 * u64::from(HOST_LINES_PER_SECOND), "{events}");
            assert!(dropped > 0);
            // The view keeps the same totals.
            h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
            wait_view(&mut h, &id, |_| true);
            let v = run_view(&h, &id, run);
            assert_eq!((v.events, v.dropped), (events, dropped));
        }

        #[test]
        fn stop_kills_the_device_pid_not_only_the_child() {
            let (mut h, id, dev) = frida_device(|_| {});
            let run = run_started(&mut h, &id, PKG);
            let pid = child_pid(&dev, run);
            assert!(pid_alive(&pid));
            // Right after a start the pid file may not yet name the
            // wrapper: the first stop says "foreign", and the core asks
            // once more after a short wait.
            std::fs::write(dev.join("run-foreign"), "1").unwrap();
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run,
            }));
            assert_eq!(ended_of(&mut h, &id, run), "Stopped");
            let id_text = run.0.to_string();
            assert_eq!(lines(&dev, "run-stops"), [id_text.clone(), id_text]);
            // The device's process got its stop, and the local child is gone.
            assert!(dev.join(format!("stop-{}", run.0)).exists());
            wait_dead(&pid);
            wait_run_state(&mut h, &id, run, FridaRunState::Ended("Stopped".into()));

            // Still "foreign" after the retry: the local child is killed all
            // the same, and the script file removed.
            let run = run_started(&mut h, &id, PKG);
            let pid = child_pid(&dev, run);
            std::fs::write(dev.join("run-foreign"), "2").unwrap();
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run,
            }));
            assert_eq!(ended_of(&mut h, &id, run), "Stopped");
            wait_dead(&pid);
            assert_eq!(lines(&dev, "run-unlinks"), [run.0.to_string()]);
            assert!(!dev.join(format!("{}.js", run.0)).exists());
        }

        #[test]
        fn child_exit_ends_run_with_app_closed() {
            let (mut h, id, dev) = frida_device(|dev| {
                std::fs::write(dev.join("inject-exit"), "").unwrap();
            });
            unpin(&mut h, &id, PKG);
            let (run, _) = wait_run(&mut h, &id, "the start", |u| {
                matches!(u, RunUpdate::State(FridaRunState::Starting))
            });
            assert_eq!(ended_of(&mut h, &id, run), "The app closed");
            // Its files on the device are cleared.
            assert_eq!(wait_lines(&dev, "run-stops", 1), [run.0.to_string()]);
            wait_gone(&dev, &format!("{}.js", run.0));
            wait_run_state(
                &mut h,
                &id,
                run,
                FridaRunState::Ended("The app closed".into()),
            );
            // An ended run doesn't count: the same package can run again.
            std::fs::remove_file(dev.join("inject-exit")).unwrap();
            run_started(&mut h, &id, PKG);
        }

        #[test]
        fn window_close_ends_runs() {
            let (mut h, id, dev) = frida_device(|_| {});
            let a = run_started(&mut h, &id, PKG);
            let b = run_started(&mut h, &id, "com.example.second");
            h.send(Command::CloseStream(id.clone()));
            assert_eq!(ended_of(&mut h, &id, a), "Stopped");
            assert_eq!(ended_of(&mut h, &id, b), "Stopped");
            // Both are stopped on the device (the run's task may stop one
            // once more, late).
            let mut want = vec![a.0.to_string(), b.0.to_string()];
            want.sort();
            let deadline = Instant::now() + WAIT;
            let stopped = loop {
                let mut stopped = lines(&dev, "run-stops");
                stopped.sort();
                stopped.dedup();
                if stopped == want || Instant::now() > deadline {
                    break stopped;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(stopped, want);
            for run in [a, b] {
                wait_gone(&dev, &format!("{}.js", run.0));
                // A child killed before the fake device ran it wrote no pid.
                if let Some(pid) = lines(&dev, &format!("inject-pid-{}", run.0)).first() {
                    wait_dead(pid);
                }
            }
        }

        #[test]
        fn error_line_ends_run_with_frida_text() {
            let (mut h, id, dev) = frida_device(|dev| {
                std::fs::write(
                    dev.join("inject-out"),
                    "{\"type\":\"error\",\"description\":\"Unable to find application \\u001b[31mcom.example.app\\u202e\"}\n",
                )
                .unwrap();
            });
            unpin(&mut h, &id, PKG);
            let (run, _) = wait_run(&mut h, &id, "the start", |u| {
                matches!(u, RunUpdate::State(FridaRunState::Starting))
            });
            let text = ended_of(&mut h, &id, run);
            assert_eq!(
                text,
                "Frida couldn't start: Unable to find application \u{241b}[31mcom.example.app"
            );
            // The device side is stopped too (the fake kept running).
            assert_eq!(wait_lines(&dev, "run-stops", 1), [run.0.to_string()]);
            wait_gone(&dev, &format!("{}.js", run.0));
            wait_dead(&child_pid(&dev, run));
        }

        #[test]
        fn run_script_file_removed_after_run() {
            let (mut h, id, dev) = frida_device(|_| {});
            // Stopped by the user.
            let run = run_started(&mut h, &id, PKG);
            assert!(dev.join(format!("{}.js", run.0)).exists());
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run,
            }));
            ended_of(&mut h, &id, run);
            wait_gone(&dev, &format!("{}.js", run.0));
            // Ended with the device's stop.
            let run = run_started(&mut h, &id, PKG);
            let pid = child_pid(&dev, run);
            h.send(Command::StopDevice(id.clone()));
            assert_eq!(ended_of(&mut h, &id, run), "The device stopped");
            wait_gone(&dev, &format!("{}.js", run.0));
            wait_dead(&pid);
        }

        #[test]
        fn unpin_force_stops_then_spawns() {
            let (mut h, id, dev) = frida_device(|_| {});
            let run = run_started(&mut h, &id, PKG);
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            wait_lines(&dev, "injects", 1);
            let adb = adb_text(&h);
            let stop = adb.find("'am' 'force-stop'").unwrap();
            let inject = adb
                .find("# shellcheck shell=sh\n# aemu-frida inject wrapper")
                .unwrap();
            assert!(stop < inject);
            assert_eq!(
                run_view(&h, &id, run).kind,
                RunKind::Bypass(vec![BypassPart::Unpin])
            );
        }

        /// A TLS rejection of `PKG` on `device` that started at `at`.
        fn rejection(device: &str, at: OffsetDateTime) -> FlowSummary {
            FlowSummary {
                id: FlowId(1),
                seq: 1,
                conn: 1,
                started: at,
                device: device.into(),
                package: Some(PKG.into()),
                method: "CONNECT".into(),
                scheme: "https".into(),
                host: "pinned.test".into(),
                path: String::new(),
                status: None,
                content_type: None,
                req_size: 0,
                res_size: 0,
                duration_ms: None,
                state: FlowState::TlsRejected,
                transport: Transport::Tcp,
                protocol: None,
                origin: Origin::Device,
                req_edit: EditMark::default(),
                res_edit: EditMark::default(),
                app_source: aemu_proxy::AppSource::Inferred,
                ws_messages: 0,
            }
        }

        #[test]
        fn rejections_between_reserve_and_spawn_never_count() {
            let (mut h, id, dev) = frida_device(|dev| {
                // The Unpin waits after the force-stop, before the spawn.
                std::fs::write(dev.join("hold-secure"), "").unwrap();
            });
            unpin(&mut h, &id, PKG);
            wait_file(&dev, "secure-held");
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            assert!(lines(&dev, "injects").is_empty());
            // The old process's last retry lands here.
            let between = OffsetDateTime::now_utc();
            std::thread::sleep(Duration::from_millis(20));
            std::fs::remove_file(dev.join("hold-secure")).unwrap();
            let v = wait_view(&mut h, &id, |v| {
                v.runs
                    .iter()
                    .any(|r| r.package == PKG && r.state == FridaRunState::Running)
            });
            let run = v.runs.iter().find(|r| r.package == PKG).unwrap();
            let spawned = run.spawned.expect("the spawn time");
            assert!(run.started < between && between < spawned);
            assert_eq!(run.ended, None);
            let flows = [rejection(&id, between)];
            assert_eq!(
                unpin_outcome(&flows, &id, PKG, spawned, spawned, None),
                UnpinOutcome::Waiting
            );
            // One after the spawn decides it.
            let flows = [rejection(&id, spawned)];
            assert_eq!(
                unpin_outcome(&flows, &id, PKG, spawned, spawned, None),
                UnpinOutcome::StillRejected("pinned.test".into())
            );
        }

        #[test]
        fn unpin_of_missing_package_is_refused() {
            let (mut h, id, dev) = frida_device(|dev| {
                std::fs::write(dev.join("missing-com.example.gone"), "").unwrap();
            });
            unpin(&mut h, &id, "com.example.gone");
            // The refusal names its app (a TLS card of another app keeps
            // waiting).
            let u = h.wait_tool(&id, |u| matches!(u, ToolUpdate::UnpinFailed { .. }));
            let ToolUpdate::UnpinFailed { package, error: e } = u else {
                unreachable!()
            };
            assert_eq!(package, "com.example.gone");
            assert_eq!(e.title, "That app isn't installed");
            h.drain(Duration::from_millis(200));
            // Nothing was stopped or started.
            assert!(lines(&dev, "force-stops").is_empty());
            assert!(lines(&dev, "pushes").is_empty());
            assert!(!adb_text(&h).contains("force-stop"));
            // A bad name never reaches the device at all.
            unpin(&mut h, &id, "com.example;reboot");
            device_error(&mut h, &id, "package");
            assert!(!adb_text(&h).contains("reboot"));
        }

        #[test]
        fn unpin_accepts_a_system_package() {
            let (mut h, id, dev) = frida_device(|_| {});
            let run = run_started(&mut h, &id, "com.android.chrome");
            assert_eq!(lines(&dev, "force-stops"), ["com.android.chrome"]);
            assert_eq!(
                wait_lines(&dev, "injects", 1),
                [format!("{} -f com.android.chrome", run.0)]
            );
        }

        #[test]
        fn unpin_replaces_an_existing_run_for_the_package() {
            let (mut h, id, dev) = frida_device(|_| {});
            let first = run_started(&mut h, &id, PKG);
            let second = run_started(&mut h, &id, PKG);
            assert_ne!(first, second);
            // The first one was stopped (on the device too) before the
            // second was spawned, and the app was force-stopped twice.
            assert_eq!(ended_of(&mut h, &id, first), "Stopped");
            assert!(lines(&dev, "run-stops").contains(&first.0.to_string()));
            assert_eq!(lines(&dev, "force-stops"), [PKG, PKG]);
            assert_eq!(run_view(&h, &id, second).state, FridaRunState::Running);
        }

        #[test]
        fn spawn_failure_reports_frida_error_text() {
            let (mut h, id, dev) = frida_device(|dev| {
                std::fs::write(
                    dev.join("inject-out"),
                    "{\"type\":\"error\",\"description\":\"Unable to find application with identifier 'com.example.app'\"}\n",
                )
                .unwrap();
                std::fs::write(dev.join("inject-exit"), "").unwrap();
            });
            unpin(&mut h, &id, PKG);
            let (run, _) = wait_run(&mut h, &id, "the start", |u| {
                matches!(u, RunUpdate::State(FridaRunState::Starting))
            });
            assert_eq!(
                ended_of(&mut h, &id, run),
                "Frida couldn't start: Unable to find application with identifier 'com.example.app'"
            );
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
        }

        /// frida-inject's `start()` failures (spawn, attach, script load)
        /// are `printerr ("%s\n", e.message)` and exit code 4: plain text
        /// on stderr, not a JSON message.
        #[test]
        fn plain_text_spawn_failure_reports_frida_error() {
            let (mut h, id, dev) = frida_device(|dev| {
                std::fs::write(
                    dev.join("inject-err"),
                    "Unable to find application with identifier 'com.example.app'\u{1b}[31m\n",
                )
                .unwrap();
            });
            unpin(&mut h, &id, PKG);
            let (run, _) = wait_run(&mut h, &id, "the start", |u| {
                matches!(u, RunUpdate::State(FridaRunState::Starting))
            });
            let ended = ended_of(&mut h, &id, run);
            assert!(
                ended.starts_with(
                    "Frida couldn't start: Unable to find application with identifier 'com.example.app'"
                ),
                "{ended}"
            );
            // Made plain: no escape sequence reaches the UI.
            assert!(!ended.contains('\u{1b}'), "{ended:?}");
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
        }

        #[test]
        fn unpin_ready_lists_hooked_and_missing() {
            let (mut h, id, _dev) = frida_device(|dev| {
                std::fs::write(
                    dev.join("inject-out"),
                    r#"{"type":"send","payload":{"aemu":1,"kind":"hooks","part":"unpin","hooked":["okhttp3.CertificatePinner","TrustManagerImpl"],"missing":["TrustKit"]}}"#.to_owned() + "\n",
                )
                .unwrap();
            });
            let run = run_started(&mut h, &id, PKG);
            // (The view may have arrived while `run_started` waited.)
            let want = id.clone();
            let Event::Frida { view: v, .. } = seen_or_wait(&mut h, "the hooked view", |e| {
                matches!(e, Event::Frida { device, view } if *device == want
                    && view.runs.iter().any(|r| r.run == run && !r.hooked.is_empty()))
            }) else {
                unreachable!()
            };
            let r = v.runs.iter().find(|r| r.run == run).unwrap();
            assert_eq!(r.hooked, ["okhttp3.CertificatePinner", "TrustManagerImpl"]);
            assert_eq!(r.missing, ["TrustKit"]);
            assert_eq!(r.state, FridaRunState::Running);
        }

        /// `aemu-fi` block-buffers its output on a pipe: the run gets a
        /// pty on the device (`shell -t -t`), and the device command stays
        /// one quoted line after it.
        #[test]
        fn inject_runs_under_a_pty_argv() {
            let (mut h, id, dev) = frida_device(|_| {});
            let run = run_started(&mut h, &id, PKG);
            wait_lines(&dev, "injects", 1);
            let adb = adb_text(&h);
            // (The log holds one argv entry per line; the script itself
            // has line breaks.)
            let at = adb
                .find("# shellcheck shell=sh\n# aemu-frida inject wrapper")
                .unwrap();
            let before = adb.get(..at).unwrap();
            assert!(
                before.ends_with("\nshell\n-t\n-t\n'sh' '-c' '"),
                "{:?}",
                before.get(before.len().saturating_sub(80)..)
            );
            // The script's arguments are in the same entry, after it.
            let tail = format!("' 'sh' '{FRIDA_VERSION}' '{}' '-f' '{PKG}'\n", run.0);
            assert!(adb.get(at..).unwrap().contains(&tail), "{adb}");
            // Only the run gets a pty: its stop doesn't.
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run,
            }));
            ended_of(&mut h, &id, run);
            let adb = adb_text(&h);
            assert_eq!(adb.matches("\nshell\n-t\n-t\n").count(), 1, "{adb}");
        }

        /// Under a pty every line ends in `\r\n` (one that already ended in
        /// `\r` in `\r\r\n`), and a pty may add control bytes: the events
        /// parse all the same.
        #[test]
        fn crlf_lines_parse() {
            let report = r#"{"type":"send","payload":{"aemu":1,"kind":"hooks","part":"unpin","hooked":["TrustManagerImpl"],"missing":["TrustKit"]}}"#;
            let hit = r#"{"type":"send","payload":{"aemu":1,"kind":"hit","what":"TrustManagerImpl","host":"example.com"}}"#;
            let (mut h, id, _dev) = frida_device(|dev| {
                std::fs::write(
                    dev.join("inject-out"),
                    format!("{report}\r\n{hit}\r\r\n\u{4}\u{8}{hit}\r\n"),
                )
                .unwrap();
            });
            let run = run_started(&mut h, &id, PKG);
            let (_, update) = wait_run(&mut h, &id, "the unpin report", |u| {
                matches!(u, RunUpdate::Hooks { .. })
            });
            let RunUpdate::Hooks {
                hooked, missing, ..
            } = update
            else {
                unreachable!()
            };
            assert_eq!(hooked, ["TrustManagerImpl"]);
            assert_eq!(missing, ["TrustKit"]);
            let want = (
                "TrustManagerImpl".to_owned(),
                Some("example.com".to_owned()),
            );
            let deadline = Instant::now() + WAIT;
            loop {
                let hits: Vec<_> = h
                    .seen
                    .iter()
                    .filter_map(|e| match e {
                        Event::FridaRun {
                            run: r,
                            update: RunUpdate::Hit { what, host },
                            ..
                        } if *r == run => Some((what.clone(), host.clone())),
                        _ => None,
                    })
                    .collect();
                if hits.len() >= 2 {
                    assert_eq!(hits, [want.clone(), want]);
                    break;
                }
                assert!(Instant::now() < deadline, "hits: {hits:?}");
                h.drain(Duration::from_millis(50));
            }
            assert_eq!(run_view(&h, &id, run).state, FridaRunState::Running);
        }

        /// A pty merges stderr into stdout: frida-inject's plain-text start
        /// error (`printerr`, then an exit) arrives as an ordinary line
        /// ending in `\r\n`, and still ends the run with Frida's words.
        #[test]
        fn merged_stderr_start_error_still_reported() {
            let (mut h, id, _dev) = frida_device(|dev| {
                std::fs::write(
                    dev.join("inject-out"),
                    "Unable to find process with pid 999999\r\n",
                )
                .unwrap();
                std::fs::write(dev.join("inject-code"), "1").unwrap();
            });
            unpin(&mut h, &id, PKG);
            let (run, _) = wait_run(&mut h, &id, "the start", |u| {
                matches!(u, RunUpdate::State(FridaRunState::Starting))
            });
            assert_eq!(
                ended_of(&mut h, &id, run),
                "Frida couldn't start: Unable to find process with pid 999999"
            );
        }

        /// frida-inject writes what it still holds when the stop's SIGTERM
        /// reaches it: those last lines are read before the run's adb child
        /// is closed.
        #[test]
        fn stop_drains_the_tail_before_closing() {
            let report = r#"{"type":"send","payload":{"aemu":1,"kind":"hooks","part":"unpin","hooked":["TrustManagerImpl"],"missing":[]}}"#;
            let (mut h, id, dev) = frida_device(|dev| {
                std::fs::write(dev.join("inject-tail"), format!("{report}\r\n")).unwrap();
            });
            let run = run_started(&mut h, &id, PKG);
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run,
            }));
            assert_eq!(ended_of(&mut h, &id, run), "Stopped");
            let unpin_at = h.seen.iter().position(|e| {
                matches!(e, Event::FridaRun { run: r, update: RunUpdate::Hooks { hooked, .. }, .. }
                    if *r == run && hooked.as_slice() == ["TrustManagerImpl"])
            });
            let ended_at = h.seen.iter().position(|e| {
                matches!(e, Event::FridaRun { run: r, update: RunUpdate::State(FridaRunState::Ended(_)), .. }
                    if *r == run)
            });
            assert!(unpin_at.is_some(), "the tail was lost");
            assert!(unpin_at < ended_at, "{unpin_at:?} {ended_at:?}");
            assert_eq!(lines(&dev, "run-stops"), [run.0.to_string()]);
        }

        #[test]
        fn refused_unpin_never_force_stops() {
            let (mut h, id, dev) = frida_device(|_| {});
            for n in 0..MAX_RUNS_PER_DEVICE {
                run_started(&mut h, &id, &format!("com.example.app{n}"));
            }
            assert_eq!(lines(&dev, "force-stops").len(), 4);
            unpin(&mut h, &id, "com.example.fifth");
            device_error(&mut h, &id, "Frida runs");
            h.drain(Duration::from_millis(300));
            // The refused Unpin left the app alone.
            let stops = lines(&dev, "force-stops");
            assert_eq!(stops.len(), 4, "{stops:?}");
            assert!(!stops.contains(&"com.example.fifth".to_owned()));
        }

        #[test]
        fn concurrent_unpin_for_same_package_is_refused_before_force_stop() {
            let (mut h, id, dev) = frida_device(|dev| {
                // The first Unpin stays Starting until the hold is lifted.
                std::fs::write(dev.join("hold-secure"), "").unwrap();
            });
            unpin(&mut h, &id, PKG);
            wait_file(&dev, "secure-held");
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            unpin(&mut h, &id, PKG);
            let e = device_error(&mut h, &id, "An Unpin for this app is already starting");
            assert_eq!(e.title, "An Unpin for this app is already starting");
            h.drain(Duration::from_millis(200));
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            std::fs::remove_file(dev.join("hold-secure")).unwrap();
            wait_lines(&dev, "injects", 1);
            h.drain(Duration::from_millis(200));
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            assert_eq!(lines(&dev, "injects").len(), 1);
        }

        #[test]
        fn window_close_during_replace_wait_aborts_unpin() {
            let (mut h, id, dev) = frida_device(|_| {});
            let first = run_started(&mut h, &id, PKG);
            // The old run's stop hangs on the device, so the replace waits.
            std::fs::write(dev.join("run-stop-hold"), "").unwrap();
            let before = h.seen.len();
            unpin(&mut h, &id, PKG);
            wait_file(&dev, "run-stop-held");
            h.send(Command::CloseStream(id.clone()));
            let deadline = Instant::now() + WAIT;
            let second = loop {
                let found = h.seen.iter().skip(before).find_map(|e| match e {
                    Event::FridaRun {
                        device,
                        run,
                        update: RunUpdate::State(FridaRunState::Ended(_)),
                    } if *device == id && *run != first => Some(*run),
                    _ => None,
                });
                if let Some(r) = found {
                    break r;
                }
                assert!(Instant::now() < deadline, "the new run never ended");
                h.drain(Duration::from_millis(50));
            };
            assert_eq!(ended_of(&mut h, &id, second), "Stopped");
            std::fs::remove_file(dev.join("run-stop-hold")).unwrap();
            h.drain(Duration::from_millis(500));
            // Not force-stopped again, not spawned.
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            assert_eq!(lines(&dev, "injects").len(), 1);
        }

        const CLEANUP_FAILED: &str = "Couldn't clear an earlier Frida session on this device";

        #[test]
        fn failed_cleanup_blocks_new_runs_with_a_reason() {
            let (mut h, id, dev) = frida_device(|dev| {
                std::fs::write(dev.join("run-list-fail"), "").unwrap();
            });
            // The device-up clean-up failed and stays due: no run starts.
            unpin(&mut h, &id, PKG);
            let e = device_error(&mut h, &id, CLEANUP_FAILED);
            assert_eq!(e.title, CLEANUP_FAILED);
            assert_eq!(e.next_step, "Try again, or restart the device.");
            assert!(!e.details.is_empty(), "the reason: {e:?}");
            let (_, end) = wait_run(&mut h, &id, "the refused run's end", |u| {
                matches!(u, RunUpdate::State(FridaRunState::Ended(_)))
            });
            assert!(
                matches!(&end, RunUpdate::State(FridaRunState::Ended(t)) if t.starts_with("Frida couldn't start: ")),
                "{end:?}"
            );
            // No server either.
            h.send(Command::Frida(FridaCommand::StartServer(id.clone())));
            device_error(&mut h, &id, CLEANUP_FAILED);
            h.drain(Duration::from_millis(300));
            assert!(lines(&dev, "injects").is_empty());
            assert!(lines(&dev, "tokens").is_empty());
            // Once the clean-up works, runs start again.
            std::fs::remove_file(dev.join("run-list-fail")).unwrap();
            run_started(&mut h, &id, PKG);
        }

        #[test]
        fn cleanup_never_stops_this_app_runs_own_runs() {
            let devdir = tempfile::tempdir().unwrap();
            let dev = devdir.path().to_path_buf();
            let mut a = Attached::prepared(&device_rules(&dev), 0.0, |h, _| plant_frida(h));
            let id = a.id.clone();
            let own = run_started(&mut a.h, &id, PKG);
            // The device lists this run and one an earlier app run left.
            std::fs::write(dev.join("runs"), format!("run {}\nrun 77\n", own.0)).unwrap();
            // A snapshot load brings the device up again: its clean-up runs.
            a.fake.snapshots.lock().unwrap().push("s1".into());
            a.h.send(Command::LoadSnapshot {
                id: id.clone(),
                name: "s1".into(),
            });
            let deadline = Instant::now() + WAIT;
            while !lines(&dev, "run-stops").contains(&"77".to_owned()) {
                assert!(Instant::now() < deadline, "the stale run was never stopped");
                std::thread::sleep(Duration::from_millis(20));
            }
            a.h.drain(Duration::from_millis(300));
            assert!(
                !lines(&dev, "run-stops").contains(&own.0.to_string()),
                "{:?}",
                lines(&dev, "run-stops")
            );
            a.end();
        }

        #[test]
        fn run_ids_do_not_repeat_across_app_runs() {
            let (mut h1, id1, _d1) = frida_device(|_| {});
            let a = run_started(&mut h1, &id1, PKG);
            let b = run_started(&mut h1, &id1, "com.example.second");
            assert_ne!(a, b);
            // Another app run (another core) starts elsewhere.
            let (mut h2, id2, _d2) = frida_device(|_| {});
            let c = run_started(&mut h2, &id2, PKG);
            assert!(c != a && c != b, "{a:?} {b:?} {c:?}");
            assert!(a.0 > 0 && c.0 > 0);
        }

        /// A trace line longer than adb's 4 KiB line cap.
        fn long_trace_line() -> String {
            let arg = "é".repeat(2000);
            format!(
                r#"{{"type":"send","payload":{{"aemu":1,"kind":"trace","p":"crypto","api":"javax.crypto.Cipher.doFinal","args":["{arg}"],"ret":null,"tid":7,"ts":1700000000000}}}}"#
            )
        }

        #[test]
        fn cut_event_line_is_counted_as_dropped() {
            let (mut h, id, _dev) = frida_device(|dev| {
                let out = format!("{}\n{}\n", long_trace_line(), trace_line(1));
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            let run = run_started(&mut h, &id, PKG);
            wait_run(&mut h, &id, "the drop", |u| {
                matches!(u, RunUpdate::Dropped(1))
            });
            wait_run(&mut h, &id, "the event", |u| {
                matches!(u, RunUpdate::Trace(_))
            });
            h.drain(Duration::from_millis(200));
            h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
            wait_view(&mut h, &id, |_| true);
            let v = run_view(&h, &id, run);
            assert_eq!((v.events, v.dropped, v.too_long), (1, 1, 1));
            assert_eq!(v.state, FridaRunState::Running);
        }

        #[test]
        fn cut_error_before_first_event_ends_the_run() {
            let (mut h, id, _dev) = frida_device(|dev| {
                let long = "x".repeat(5000);
                std::fs::write(
                    dev.join("inject-out"),
                    format!("{{\"type\":\"error\",\"description\":\"{long}\"}}\n"),
                )
                .unwrap();
            });
            unpin(&mut h, &id, PKG);
            let (run, _) = wait_run(&mut h, &id, "the start", |u| {
                matches!(u, RunUpdate::State(FridaRunState::Starting))
            });
            assert_eq!(
                ended_of(&mut h, &id, run),
                "Frida couldn't start: the error was too long to read"
            );
        }

        #[test]
        fn script_errors_after_the_first_event_are_counted() {
            let (mut h, id, _dev) = frida_device(|dev| {
                let mut out = String::new();
                out.push_str(&trace_line(0));
                out.push('\n');
                for _ in 0..3 {
                    out.push_str(
                        r#"{"type":"error","description":"TypeError: \u001b[1mnot a function"}"#,
                    );
                    out.push('\n');
                }
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            let run = run_started(&mut h, &id, PKG);
            let (_, u) = wait_run(&mut h, &id, "the script error", |u| {
                matches!(u, RunUpdate::ScriptError(_))
            });
            assert_eq!(
                u,
                RunUpdate::ScriptError("TypeError: \u{241b}[1mnot a function".into())
            );
            h.drain(Duration::from_millis(300));
            // At most one a second goes out; all are counted.
            let sent = h
                .seen
                .iter()
                .filter(|e| matches!(e, Event::FridaRun { update: RunUpdate::ScriptError(_), run: r, .. } if *r == run))
                .count();
            assert_eq!(sent, 1);
            h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
            wait_view(&mut h, &id, |_| true);
            let v = run_view(&h, &id, run);
            assert_eq!(v.errors, 3);
            assert_eq!(v.state, FridaRunState::Running);
        }

        #[test]
        fn quit_ends_runs_within_the_limit() {
            let (mut h, id, dev) = frida_device(|_| {});
            let a = run_started(&mut h, &id, PKG);
            let b = run_started(&mut h, &id, "com.example.second");
            let t = Instant::now();
            h.quit(false);
            assert!(t.elapsed() < QUIT_BOUND, "{:?}", t.elapsed());
            let mut stopped = lines(&dev, "run-stops");
            stopped.sort();
            stopped.dedup();
            let mut want = vec![a.0.to_string(), b.0.to_string()];
            want.sort();
            assert_eq!(stopped, want);
        }

        #[test]
        fn device_gone_ends_runs() {
            let (mut h, id, _dev) = frida_device(|_| {});
            let run = run_started(&mut h, &id, PKG);
            let pid = h.emulator_pid(&id);
            std::process::Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status()
                .unwrap();
            assert_eq!(ended_of(&mut h, &id, run), "The device stopped");
        }

        const READY: &str = r#"{"type":"send","payload":{"aemu":1,"kind":"ready"}}"#;

        #[test]
        fn trace_spawn_force_stops_first() {
            let (mut h, id, dev) = frida_device(|dev| {
                let mut out = String::new();
                for n in 0..3 {
                    out.push_str(&trace_line(n));
                    out.push('\n');
                }
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            let presets = [Preset::Prefs, Preset::Crypto];
            let run = trace_started(&mut h, &id, PKG, &presets, true);
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            assert_eq!(
                wait_lines(&dev, "injects", 1),
                [format!("{} -f {PKG}", run.0)]
            );
            let adb = adb_text(&h);
            let stop = adb.find("'am' 'force-stop'").unwrap();
            let inject = adb
                .find("# shellcheck shell=sh\n# aemu-frida inject wrapper")
                .unwrap();
            assert!(stop < inject);
            // The trace bundle of the chosen presets was pushed.
            assert_eq!(
                std::fs::read_to_string(dev.join(format!("{}.js", run.0))).unwrap(),
                aemu_frida::trace_bundle(&presets)
            );
            assert_eq!(
                run_view(&h, &id, run).kind,
                RunKind::Trace(vec![Preset::Crypto, Preset::Prefs])
            );
            // The trace is in the store, its events too.
            let traces = h.handle().traces();
            let deadline = Instant::now() + WAIT;
            while traces.traces(&id).first().is_none_or(|m| m.events < 3) {
                assert!(
                    Instant::now() < deadline,
                    "the events never reached the store"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            let metas = traces.traces(&id);
            assert_eq!(metas.len(), 1);
            let m = &metas[0];
            assert_eq!((m.package.as_str(), m.device.as_str()), (PKG, id.as_str()));
            assert_eq!(m.presets, [Preset::Crypto, Preset::Prefs]);
            assert!(
                m.name.starts_with("com-example-app-crypto-prefs-"),
                "{}",
                m.name
            );
            let page = traces.trace_page(&id, &m.name, 1, 10);
            assert_eq!(page.len(), 2);
            assert_eq!(page[0].args, ["AES/GCM", "1"]);
            // A package that isn't installed is refused before any stop.
            std::fs::write(dev.join("missing-com.example.gone"), "").unwrap();
            trace(&mut h, &id, "com.example.gone", &[Preset::File], true);
            device_error(&mut h, &id, "That app isn't installed");
            h.drain(Duration::from_millis(200));
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            // No preset: nothing to trace.
            trace(&mut h, &id, "com.example.other", &[], true);
            device_error(&mut h, &id, "preset");
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
        }

        #[test]
        fn trace_attach_needs_a_running_app() {
            let (mut h, id, dev) = frida_device(|_| {});
            trace(&mut h, &id, PKG, &[Preset::Network], false);
            let e = device_error(&mut h, &id, "The app isn't running");
            assert_eq!(e.title, "The app isn't running");
            h.drain(Duration::from_millis(200));
            assert!(lines(&dev, "pushes").is_empty());
            assert!(lines(&dev, "injects").is_empty());
            // Running: attached to its pid, never force-stopped.
            std::fs::write(dev.join(format!("pid-{PKG}")), "4321\n").unwrap();
            let run = trace_started(&mut h, &id, PKG, &[Preset::Network], false);
            assert_eq!(
                wait_lines(&dev, "injects", 1),
                [format!("{} -p 4321", run.0)]
            );
            assert!(lines(&dev, "force-stops").is_empty());
            // Hostile or ambiguous answers are refused.
            for (pkg, answer) in [
                ("com.example.two", "4321 4322\n"),
                ("com.example.junk", "12ab\n"),
                ("com.example.zero", "0\n"),
            ] {
                std::fs::write(dev.join(format!("pid-{pkg}")), answer).unwrap();
                trace(&mut h, &id, pkg, &[Preset::Network], false);
                device_error(&mut h, &id, "The app");
            }
            h.drain(Duration::from_millis(200));
            assert_eq!(lines(&dev, "injects").len(), 1);
        }

        #[test]
        fn trace_error_before_first_call_does_not_end_after_ready() {
            let (mut h, id, _dev) = frida_device(|dev| {
                let out = format!(
                    "{READY}\n{}\n{}\n",
                    r#"{"type":"error","description":"TypeError: not a function"}"#,
                    trace_line(5)
                );
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            let run = trace_started(&mut h, &id, PKG, &[Preset::Crypto], true);
            wait_run(
                &mut h,
                &id,
                "the script error",
                |u| matches!(u, RunUpdate::ScriptError(t) if t == "TypeError: not a function"),
            );
            wait_run(&mut h, &id, "the trace", |u| {
                matches!(u, RunUpdate::Trace(_))
            });
            h.drain(Duration::from_millis(200));
            h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
            wait_view(&mut h, &id, |_| true);
            let v = run_view(&h, &id, run);
            assert_eq!(v.state, FridaRunState::Running);
            assert_eq!((v.errors, v.events), (1, 1));
        }

        #[test]
        fn trace_for_a_package_with_an_active_run_is_refused() {
            let (mut h, id, dev) = frida_device(|_| {});
            let unpinned = run_started(&mut h, &id, PKG);
            trace(&mut h, &id, PKG, &[Preset::Crypto], true);
            let e = device_error(&mut h, &id, "already has a Frida run");
            assert_eq!(e.title, "This app already has a Frida run");
            h.drain(Duration::from_millis(300));
            // Refused before the app was touched; the Unpin run goes on.
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            assert_eq!(lines(&dev, "injects").len(), 1);
            assert_eq!(run_view(&h, &id, unpinned).state, FridaRunState::Running);
            // A Trace run refuses a second Trace too.
            std::fs::write(dev.join("pid-com.example.other"), "99\n").unwrap();
            trace_started(&mut h, &id, "com.example.other", &[Preset::File], false);
            trace(&mut h, &id, "com.example.other", &[Preset::File], true);
            device_error(&mut h, &id, "already has a Frida run");
            h.drain(Duration::from_millis(200));
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
        }

        #[test]
        fn refused_trace_never_force_stops() {
            let (mut h, id, dev) = frida_device(|_| {});
            for n in 0..MAX_RUNS_PER_DEVICE {
                run_started(&mut h, &id, &format!("com.example.app{n}"));
            }
            trace(&mut h, &id, "com.example.fifth", &[Preset::Crypto], true);
            device_error(&mut h, &id, "Frida runs");
            h.drain(Duration::from_millis(300));
            let stops = lines(&dev, "force-stops");
            assert_eq!(stops.len(), 4, "{stops:?}");
            assert!(!stops.contains(&"com.example.fifth".to_owned()));
            // No trace was recorded for it.
            assert!(h.handle().traces().traces(&id).is_empty());
        }

        #[test]
        fn unpin_replaces_an_active_trace_run() {
            let (mut h, id, dev) = frida_device(|_| {});
            let traced = trace_started(&mut h, &id, PKG, &[Preset::Crypto], true);
            let unpinned = run_started(&mut h, &id, PKG);
            assert_eq!(ended_of(&mut h, &id, traced), "Stopped");
            assert!(lines(&dev, "run-stops").contains(&traced.0.to_string()));
            assert_eq!(lines(&dev, "force-stops"), [PKG, PKG]);
            let v = run_view(&h, &id, unpinned);
            assert_eq!(
                (v.state, v.kind),
                (
                    FridaRunState::Running,
                    RunKind::Bypass(vec![BypassPart::Unpin])
                )
            );
            // The ended trace stays in the store.
            assert_eq!(h.handle().traces().traces(&id).len(), 1);
        }

        fn bypass(h: &mut Harness, id: &str, package: &str, parts: &[BypassPart]) {
            h.send(Command::Frida(FridaCommand::Bypass {
                device: id.to_owned(),
                package: package.to_owned(),
                parts: parts.to_vec(),
            }));
        }

        fn bypass_started(h: &mut Harness, id: &str, package: &str, parts: &[BypassPart]) -> RunId {
            started_by(h, id, package, |h| bypass(h, id, package, parts))
        }

        #[test]
        fn bypass_root_force_stops_then_spawns() {
            let (mut h, id, dev) = frida_device(|_| {});
            let run = bypass_started(&mut h, &id, PKG, &[BypassPart::Root]);
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            assert_eq!(
                wait_lines(&dev, "injects", 1),
                [format!("{} -f {PKG}", run.0)]
            );
            let adb = adb_text(&h);
            let stop = adb.find("'am' 'force-stop'").unwrap();
            let inject = adb
                .find("# shellcheck shell=sh\n# aemu-frida inject wrapper")
                .unwrap();
            assert!(stop < inject);
            // The root bypass alone was pushed.
            assert_eq!(
                std::fs::read_to_string(dev.join(format!("{}.js", run.0))).unwrap(),
                aemu_frida::bypass_bundle(&[BypassPart::Root])
            );
            let v = run_view(&h, &id, run);
            assert_eq!(v.kind, RunKind::Bypass(vec![BypassPart::Root]));
            assert!(!v.kind.unpins());
            assert_eq!(v.kind.parts(), [BypassPart::Root]);
            // No part: nothing to run, and the app isn't touched.
            bypass(&mut h, &id, "com.example.other", &[]);
            device_error(&mut h, &id, "Choose");
            h.drain(Duration::from_millis(200));
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
        }

        #[test]
        fn root_after_unpin_restarts_with_both() {
            let (mut h, id, dev) = frida_device(|_| {});
            let unpinned = run_started(&mut h, &id, PKG);
            let both = bypass_started(&mut h, &id, PKG, &[BypassPart::Root]);
            assert_eq!(ended_of(&mut h, &id, unpinned), "Stopped");
            assert_eq!(lines(&dev, "force-stops"), [PKG, PKG]);
            let union = [BypassPart::Unpin, BypassPart::Root];
            let v = run_view(&h, &id, both);
            assert_eq!(v.kind, RunKind::Bypass(union.to_vec()));
            assert!(v.kind.unpins());
            assert_eq!(
                std::fs::read_to_string(dev.join(format!("{}.js", both.0))).unwrap(),
                aemu_frida::bypass_bundle(&union)
            );
            // Unpin again adds nothing new: the union stays, the app restarts.
            let again = run_started(&mut h, &id, PKG);
            assert_eq!(ended_of(&mut h, &id, both), "Stopped");
            assert_eq!(
                run_view(&h, &id, again).kind,
                RunKind::Bypass(union.to_vec())
            );
            // Screenshots joins them, in `BypassPart::ALL` order.
            let three = bypass_started(&mut h, &id, PKG, &[BypassPart::Screenshots]);
            assert_eq!(
                run_view(&h, &id, three).kind,
                RunKind::Bypass(vec![
                    BypassPart::Unpin,
                    BypassPart::Root,
                    BypassPart::Screenshots
                ])
            );
            // The Frida-detection and Emulator parts (F2) and the Flutter
            // part (F15) join them all, after Screenshots.
            let all = bypass_started(
                &mut h,
                &id,
                PKG,
                &[
                    BypassPart::Flutter,
                    BypassPart::Emulator,
                    BypassPart::AntiFrida,
                ],
            );
            assert_eq!(
                run_view(&h, &id, all).kind,
                RunKind::Bypass(BypassPart::ALL.to_vec())
            );
        }

        #[test]
        fn bypass_replaces_a_trace_run_as_unpin_did() {
            let (mut h, id, dev) = frida_device(|_| {});
            let traced = trace_started(&mut h, &id, PKG, &[Preset::Crypto], true);
            let bypassed = bypass_started(&mut h, &id, PKG, &[BypassPart::Screenshots]);
            assert_eq!(ended_of(&mut h, &id, traced), "Stopped");
            assert!(lines(&dev, "run-stops").contains(&traced.0.to_string()));
            assert_eq!(lines(&dev, "force-stops"), [PKG, PKG]);
            // A trace's presets are no bypass part: only the clicked part runs.
            let v = run_view(&h, &id, bypassed);
            assert_eq!(
                (v.state, v.kind),
                (
                    FridaRunState::Running,
                    RunKind::Bypass(vec![BypassPart::Screenshots])
                )
            );
            assert_eq!(h.handle().traces().traces(&id).len(), 1);
        }

        // Custom script runs (M6 T15).

        /// The runner's `ready`, with the run's nonce (the fake puts it in).
        const SCRIPT_READY: &str =
            r#"{"type":"send","payload":{"aemu":1,"kind":"ready","nonce":"@NONCE@"}}"#;

        /// A console line as the runner relays it.
        fn log_line(text: &str) -> String {
            format!(
                r#"{{"type":"send","payload":{{"aemu":1,"kind":"log","level":"info","text":"{text}","nonce":"@NONCE@"}}}}"#
            )
        }

        /// Saves `text` as script `name`; its SHA-256 as the store lists it.
        fn save_script(h: &mut Harness, name: &str, text: &str) -> String {
            h.send(Command::Scripts(ScriptCommand::Save {
                name: name.to_owned(),
                text: text.to_owned(),
            }));
            let want = sha256_hex(text.as_bytes());
            let (n, w) = (name.to_owned(), want.clone());
            h.wait_for("the saved script", |e| {
                matches!(e, Event::Scripts(list)
                    if list.iter().any(|i| i.name == n && i.sha256 == w))
            });
            want
        }

        fn run_script(
            h: &mut Harness,
            id: &str,
            package: &str,
            name: &str,
            sha256: &str,
            spawn: bool,
            also: &[BypassPart],
        ) {
            h.send(Command::Frida(FridaCommand::RunScript {
                device: id.to_owned(),
                package: package.to_owned(),
                script: name.to_owned(),
                sha256: sha256.to_owned(),
                spawn,
                also: also.to_vec(),
            }));
        }

        fn script_started(
            h: &mut Harness,
            id: &str,
            package: &str,
            name: &str,
            sha256: &str,
            spawn: bool,
        ) -> RunId {
            started_by(h, id, package, |h| {
                run_script(h, id, package, name, sha256, spawn, &[])
            })
        }

        /// Waits until run `run` keeps at least `n` output lines.
        fn wait_output(h: &Harness, id: &str, run: RunId, n: usize) -> Vec<OutputLine> {
            let deadline = Instant::now() + WAIT;
            loop {
                let out = h.handle().run_output(id, run);
                if out.len() >= n {
                    return out;
                }
                assert!(Instant::now() < deadline, "only {} output lines", out.len());
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// The nonce packed in a pushed script.
        fn nonce_of(js: &str) -> String {
            let start = js.find("setNonce(\"").unwrap() + "setNonce(\"".len();
            js[start..start + 32].to_owned()
        }

        /// Output lines of `run` in its `RunUpdate::Output` batches.
        fn output_batches(h: &Harness, run: RunId) -> Vec<usize> {
            h.seen
                .iter()
                .filter_map(|e| match e {
                    Event::FridaRun {
                        update: RunUpdate::Output(lines),
                        run: r,
                        ..
                    } if *r == run => Some(lines.len()),
                    _ => None,
                })
                .collect()
        }

        #[test]
        fn run_script_pushes_bundle_and_spawns() {
            let (mut h, id, dev) = frida_device(|dev| {
                let out = format!("{SCRIPT_READY}\n{}\n", log_line("hello"));
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            let text = "console.log('hello');\n";
            let sha = save_script(&mut h, "probe", text);
            let run = started_by(&mut h, &id, PKG, |h| {
                run_script(h, &id, PKG, "probe", &sha, true, &[BypassPart::Root])
            });
            // Force-stopped, then spawned.
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            assert_eq!(
                wait_lines(&dev, "injects", 1),
                [format!("{} -f {PKG}", run.0)]
            );
            let adb = adb_text(&h);
            let stop = adb.find("'am' 'force-stop'").unwrap();
            let inject = adb
                .find("# shellcheck shell=sh\n# aemu-frida inject wrapper")
                .unwrap();
            assert!(stop < inject);
            // The pushed bundle holds the saved text as a literal, the
            // runner and the chosen bypass part, and was made root's 0600.
            let pushed = std::fs::read_to_string(dev.join(format!("{}.js", run.0))).unwrap();
            let literal = format!("export default {};", serde_json::to_string(text).unwrap());
            assert!(pushed.contains(&literal));
            assert!(pushed.contains(r#"run("/user/probe.js", source);"#));
            assert!(pushed.contains("/bypass/root.js"));
            assert_eq!(lines(&dev, "run-secures"), [run.0.to_string()]);
            let v = run_view(&h, &id, run);
            assert_eq!(
                v.kind,
                RunKind::Script {
                    name: "probe".into(),
                    also: vec![BypassPart::Root]
                }
            );
            // The run's nonce reached the parser: the fake's `ready` and log
            // line with it are the run's own (one output line).
            let out = wait_output(&h, &id, run, 1);
            assert_eq!(out[0].text, "hello");
            assert_eq!(out[0].kind, OutputKind::Console);
            // The nonce stays in the run: never in an event.
            let nonce = nonce_of(&pushed);
            assert!(nonce.bytes().all(|b| b.is_ascii_hexdigit()), "{nonce}");
            h.drain(Duration::from_millis(200));
            for e in &h.seen {
                assert!(!format!("{e:?} {e:#?}").contains(&nonce), "{e:?}");
            }
            // One nonce per run: the next run gets another.
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run,
            }));
            assert_eq!(ended_of(&mut h, &id, run), "Stopped");
            let again = script_started(&mut h, &id, PKG, "probe", &sha, true);
            let pushed = std::fs::read_to_string(dev.join(format!("{}.js", again.0))).unwrap();
            assert_ne!(nonce_of(&pushed), nonce);
            assert!(!pushed.contains("/bypass/root.js"));
        }

        #[test]
        fn attach_needs_running_app() {
            let (mut h, id, dev) = frida_device(|_| {});
            let sha = save_script(&mut h, "probe", "1;");
            run_script(&mut h, &id, PKG, "probe", &sha, false, &[]);
            let e = device_error(&mut h, &id, "The app isn't running");
            assert_eq!(e.title, "The app isn't running");
            // A script's own next step: nothing about tracing.
            assert_eq!(
                e.next_step,
                "Open the app first, or start the script with the app instead."
            );
            // An ambiguous answer names the script's way too.
            std::fs::write(dev.join("pid-com.example.two"), "4321 4322\n").unwrap();
            run_script(&mut h, &id, "com.example.two", "probe", &sha, false, &[]);
            let e = device_error(&mut h, &id, "more than one process");
            assert_eq!(e.next_step, "Start the script with the app instead.");
            h.drain(Duration::from_millis(200));
            assert!(lines(&dev, "pushes").is_empty());
            assert!(lines(&dev, "injects").is_empty());
            // A trace keeps its own wording.
            trace(&mut h, &id, PKG, &[Preset::Network], false);
            let e = device_error(&mut h, &id, "The app isn't running");
            assert_eq!(
                e.next_step,
                "Open the app first, or trace it from its start."
            );
            // Running: attached to its pid, never force-stopped.
            std::fs::write(dev.join(format!("pid-{PKG}")), "4321\n").unwrap();
            let run = script_started(&mut h, &id, PKG, "probe", &sha, false);
            assert_eq!(
                wait_lines(&dev, "injects", 1),
                [format!("{} -p 4321", run.0)]
            );
            assert!(lines(&dev, "force-stops").is_empty());
        }

        #[test]
        fn changed_after_consent_is_refused() {
            let (mut h, id, dev) = frida_device(|_| {});
            let consented = save_script(&mut h, "probe", "first();");
            // Saved again after the dialog showed the first text.
            let second = save_script(&mut h, "probe", "second();");
            run_script(&mut h, &id, PKG, "probe", &consented, true, &[]);
            let e = device_error(&mut h, &id, "changed");
            assert_eq!(e.title, "The script changed after you confirmed it");
            // Changed on disk behind the app's back.
            std::fs::write(h.paths.scripts.join("s-probe.js"), "third();").unwrap();
            run_script(&mut h, &id, PKG, "probe", &second, true, &[]);
            device_error(&mut h, &id, "changed");
            // No hash is no match either.
            run_script(&mut h, &id, PKG, "probe", "", true, &[]);
            device_error(&mut h, &id, "changed");
            h.drain(Duration::from_millis(300));
            // The app was never touched, nothing was pushed.
            assert!(lines(&dev, "force-stops").is_empty());
            assert!(lines(&dev, "pushes").is_empty());
            assert!(lines(&dev, "injects").is_empty());
            // The text on disk now, confirmed: it runs.
            let now = sha256_hex(b"third();");
            script_started(&mut h, &id, PKG, "probe", &now.to_uppercase(), true);
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
        }

        #[test]
        fn missing_script_is_refused() {
            let (mut h, id, dev) = frida_device(|_| {});
            let sha = sha256_hex(b"1;");
            run_script(&mut h, &id, PKG, "nope", &sha, true, &[]);
            let e = device_error(&mut h, &id, "script");
            assert_eq!(e.title, "That script doesn't exist");
            run_script(&mut h, &id, PKG, "../nope", &sha, true, &[]);
            let e = device_error(&mut h, &id, "script");
            assert_eq!(e.title, "Not a valid script name");
            // A link under its name is no script either.
            std::fs::create_dir_all(&h.paths.scripts).unwrap();
            let outside = h.tmp.path().join("outside.js");
            std::fs::write(&outside, "1;").unwrap();
            std::os::unix::fs::symlink(&outside, h.paths.scripts.join("s-linked.js")).unwrap();
            run_script(&mut h, &id, PKG, "linked", &sha, true, &[]);
            device_error(&mut h, &id, "script");
            h.drain(Duration::from_millis(300));
            assert!(lines(&dev, "force-stops").is_empty());
            assert!(lines(&dev, "pushes").is_empty());
        }

        #[test]
        fn script_run_counts_against_four() {
            let (mut h, id, dev) = frida_device(|_| {});
            let sha = save_script(&mut h, "probe", "1;");
            for n in 0..MAX_RUNS_PER_DEVICE - 1 {
                run_started(&mut h, &id, &format!("com.example.app{n}"));
            }
            let script = script_started(&mut h, &id, PKG, "probe", &sha, true);
            unpin(&mut h, &id, "com.example.fifth");
            let e = device_error(&mut h, &id, "Frida runs");
            assert!(e.details.contains('4'), "{e:?}");
            run_script(&mut h, &id, "com.example.sixth", "probe", &sha, true, &[]);
            device_error(&mut h, &id, "Frida runs");
            h.drain(Duration::from_millis(300));
            assert_eq!(lines(&dev, "injects").len(), 4);
            // The script stops: one more may start.
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run: script,
            }));
            assert_eq!(ended_of(&mut h, &id, script), "Stopped");
            run_started(&mut h, &id, "com.example.fifth");
        }

        #[test]
        fn second_run_for_app_refused() {
            let (mut h, id, dev) = frida_device(|_| {});
            let sha = save_script(&mut h, "probe", "1;");
            let other = save_script(&mut h, "other", "2;");
            let run = script_started(&mut h, &id, PKG, "probe", &sha, true);
            // A second script, the same one again, or a trace: refused.
            run_script(&mut h, &id, PKG, "other", &other, true, &[]);
            let e = device_error(&mut h, &id, "already has a Frida run");
            assert_eq!(e.title, "This app already has a Frida run");
            run_script(&mut h, &id, PKG, "probe", &sha, true, &[]);
            device_error(&mut h, &id, "already has a Frida run");
            trace(&mut h, &id, PKG, &[Preset::Crypto], true);
            device_error(&mut h, &id, "already has a Frida run");
            // A bypass never replaces a script silently.
            bypass(&mut h, &id, PKG, &[BypassPart::Root]);
            let e = device_error(&mut h, &id, "A script runs in this app");
            assert_eq!(
                e.next_step,
                "Stop the script first, or add the bypass to it."
            );
            unpin(&mut h, &id, PKG);
            device_error(&mut h, &id, "A script runs in this app");
            h.drain(Duration::from_millis(300));
            // The app was touched once, for the script, which goes on.
            assert_eq!(lines(&dev, "force-stops"), [PKG]);
            assert_eq!(lines(&dev, "injects").len(), 1);
            h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
            wait_view(&mut h, &id, |_| true);
            assert_eq!(run_view(&h, &id, run).state, FridaRunState::Running);
        }

        #[test]
        fn top_level_error_ends_run_as_script_failed() {
            let (mut h, id, dev) = frida_device(|dev| {
                let out = format!(
                    "{}\n{}\n",
                    log_line("before the throw"),
                    r#"{"type":"error","description":"ReferenceError: boom is not defined","stack":"ReferenceError: boom is not defined\n    at <eval> (/user/probe.js:2)"}"#
                );
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            assert_eq!(SCRIPT_FAILED, "The script failed");
            let sha = save_script(&mut h, "probe", "console.log('x');\nboom();\n");
            run_script(&mut h, &id, PKG, "probe", &sha, true, &[]);
            let (run, _) = wait_run(&mut h, &id, "the start", |u| {
                matches!(u, RunUpdate::State(FridaRunState::Starting))
            });
            let text = ended_of(&mut h, &id, run);
            assert_eq!(
                text,
                "The script failed: ReferenceError: boom is not defined at <eval> (/user/probe.js:2)"
            );
            // aemu-fi was stopped on the device, its child killed, its
            // script removed.
            assert_eq!(wait_lines(&dev, "run-stops", 1), [run.0.to_string()]);
            wait_gone(&dev, &format!("{}.js", run.0));
            wait_dead(&child_pid(&dev, run));
            // The output keeps what came before and the error.
            let out = h.handle().run_output(&id, run);
            let kinds: Vec<OutputKind> = out.iter().map(|l| l.kind).collect();
            assert_eq!(kinds, [OutputKind::Console, OutputKind::Error]);
            assert_eq!(out[0].text, "before the throw");
            // After `ready` an error is output and the run goes on.
            std::fs::write(
                dev.join("inject-out"),
                format!(
                    "{SCRIPT_READY}\n{}\n",
                    r#"{"type":"error","description":"TypeError: hook threw"}"#
                ),
            )
            .unwrap();
            let later = script_started(&mut h, &id, PKG, "probe", &sha, true);
            let out = wait_output(&h, &id, later, 1);
            assert_eq!(out[0].kind, OutputKind::Error);
            assert_eq!(out[0].text, "TypeError: hook threw");
            h.drain(Duration::from_millis(300));
            h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
            wait_view(&mut h, &id, |_| true);
            let v = run_view(&h, &id, later);
            assert_eq!(v.state, FridaRunState::Running);
            assert_eq!((v.errors, v.output_lines), (1, 1));
        }

        #[test]
        fn stop_works_before_ready() {
            // The script never sends `ready` (an endless loop at the top).
            let (mut h, id, dev) = frida_device(|_| {});
            let sha = save_script(&mut h, "probe", "for (;;) {}\n");
            let run = script_started(&mut h, &id, PKG, "probe", &sha, true);
            let pid = child_pid(&dev, run);
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run,
            }));
            assert_eq!(ended_of(&mut h, &id, run), "Stopped");
            assert_eq!(lines(&dev, "run-stops"), [run.0.to_string()]);
            wait_gone(&dev, &format!("{}.js", run.0));
            wait_dead(&pid);
        }

        #[test]
        fn host_rate_cap_applies_to_script_output() {
            const LINES: u64 = 800;
            let (mut h, id, _dev) = frida_device(|dev| {
                let mut out = format!("{SCRIPT_READY}\n");
                for n in 0..LINES {
                    out.push_str(&log_line(&format!("line {n}")));
                    out.push('\n');
                }
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            let sha = save_script(&mut h, "probe", "1;");
            let run = script_started(&mut h, &id, PKG, "probe", &sha, true);
            wait_run(
                &mut h,
                &id,
                "a drop count",
                |u| matches!(u, RunUpdate::Dropped(n) if *n > 0),
            );
            h.drain(Duration::from_millis(400));
            let batches = output_batches(&h, run);
            let shown: u64 = batches.iter().map(|n| *n as u64).sum();
            let dropped = h
                .seen
                .iter()
                .rev()
                .find_map(|e| match e {
                    Event::FridaRun {
                        update: RunUpdate::Dropped(n),
                        run: r,
                        ..
                    } if *r == run => Some(*n),
                    _ => None,
                })
                .unwrap();
            // Every line after `ready` is output or counted as dropped; at
            // most the cap per second is read (the fake prints them all at
            // once).
            assert_eq!(shown + dropped, LINES, "{shown} + {dropped}");
            assert!(shown <= 2 * u64::from(HOST_LINES_PER_SECOND), "{shown}");
            assert!(batches.iter().all(|n| *n <= 500), "{batches:?}");
            assert_eq!(h.handle().run_output(&id, run).len() as u64, shown);
            h.send(Command::Frida(FridaCommand::CheckServer(id.clone())));
            wait_view(&mut h, &id, |_| true);
            let v = run_view(&h, &id, run);
            assert_eq!((v.output_lines, v.dropped), (shown, dropped));
        }

        #[test]
        fn play_store_script_is_refused_with_reason() {
            let mut h = Harness::new();
            let dev = h.tmp.path().join("dev");
            std::fs::create_dir_all(&dev).unwrap();
            h.with_adb(&device_rules(&dev));
            plant_frida(&h);
            let id = h.running(DeviceKind::PlayStore);
            let sha = save_script(&mut h, "probe", "1;");
            for spawn in [true, false] {
                run_script(&mut h, &id, PKG, "probe", &sha, spawn, &[]);
                let e = device_error(&mut h, &id, "Frida");
                assert_eq!(e.next_step, FRIDA_NEEDS_ROOT);
            }
            h.drain(Duration::from_millis(300));
            assert!(lines(&dev, "force-stops").is_empty());
            assert!(lines(&dev, "pushes").is_empty());
            assert!(lines(&dev, "injects").is_empty());
        }

        #[test]
        fn output_never_logged() {
            let logs = captured_logs();
            let (mut h, id, _dev) = frida_device(|dev| {
                let out = format!(
                    "{SCRIPT_READY}\n{}\n{}\n{}\nOUT-MARKER-4 raw\n",
                    log_line("OUT-MARKER-1"),
                    r#"{"type":"send","payload":{"x":"OUT-MARKER-2"}}"#,
                    r#"{"type":"error","description":"OUT-MARKER-3"}"#,
                );
                std::fs::write(dev.join("inject-out"), out).unwrap();
            });
            let text = "console.log('TEXT-MARKER-9');\n";
            let sha = save_script(&mut h, "probe", text);
            h.send(Command::Scripts(ScriptCommand::Load("probe".into())));
            match h.wait_for("the text", |e| matches!(e, Event::ScriptText { .. })) {
                Event::ScriptText {
                    name,
                    text: t,
                    sha256,
                } => {
                    assert_eq!(
                        (name.as_str(), &*t, sha256.as_str()),
                        ("probe", text, sha.as_str())
                    );
                }
                _ => unreachable!(),
            }
            let run = script_started(&mut h, &id, PKG, "probe", &sha, true);
            let out = wait_output(&h, &id, run, 4);
            let texts: Vec<&str> = out.iter().map(|l| l.text.as_str()).collect();
            assert_eq!(
                texts,
                [
                    "OUT-MARKER-1",
                    r#"{"x":"OUT-MARKER-2"}"#,
                    "OUT-MARKER-3",
                    "OUT-MARKER-4 raw"
                ]
            );
            h.send(Command::Frida(FridaCommand::StopRun {
                device: id.clone(),
                run,
            }));
            ended_of(&mut h, &id, run);
            h.drain(Duration::from_millis(300));
            let logs = logs.lock().unwrap().clone();
            let events: Vec<String> = h.seen.iter().map(|e| format!("{e:?} {e:#?}")).collect();
            for marker in [
                "TEXT-MARKER-9",
                "OUT-MARKER-1",
                "OUT-MARKER-2",
                "OUT-MARKER-3",
                "OUT-MARKER-4",
            ] {
                assert!(!logs.contains(marker), "the log holds {marker}");
                for e in &events {
                    assert!(!e.contains(marker), "an event's Debug holds {marker}: {e}");
                }
            }
        }

        #[test]
        fn window_close_and_device_stop_end_script_runs() {
            let (mut h, id, dev) = frida_device(|_| {});
            let sha = save_script(&mut h, "probe", "1;");
            let a = script_started(&mut h, &id, PKG, "probe", &sha, true);
            let b = script_started(&mut h, &id, "com.example.second", "probe", &sha, true);
            h.send(Command::CloseStream(id.clone()));
            assert_eq!(ended_of(&mut h, &id, a), "Stopped");
            assert_eq!(ended_of(&mut h, &id, b), "Stopped");
            for run in [a, b] {
                wait_gone(&dev, &format!("{}.js", run.0));
                if let Some(pid) = lines(&dev, &format!("inject-pid-{}", run.0)).first() {
                    wait_dead(pid);
                }
            }
            let stops = lines(&dev, "run-stops");
            assert!(stops.contains(&a.0.to_string()) && stops.contains(&b.0.to_string()));

            // The device stopping ends them too.
            let (mut h, id, dev) = frida_device(|_| {});
            let sha = save_script(&mut h, "probe", "1;");
            let run = script_started(&mut h, &id, PKG, "probe", &sha, true);
            let pid = child_pid(&dev, run);
            h.send(Command::StopDevice(id.clone()));
            assert_eq!(ended_of(&mut h, &id, run), "The device stopped");
            wait_gone(&dev, &format!("{}.js", run.0));
            wait_dead(&pid);
        }
    }
}
