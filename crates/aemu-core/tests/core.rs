//! Core orchestration against a fake emulator, a fake adb and (for gRPC) an
//! in-process fake emulator server. No network, no real SDK, nothing under
//! `~/.android` or `~/Library/Android`.

use aemu_core::Settings;
use aemu_core::*;

#[test]
fn old_settings_with_disk_flag_still_load() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("settings.toml");
    std::fs::write(&file, "adb_port = 7000\nshow_disk_use = true\n").unwrap();
    let (s, warning) = Settings::load(&file);
    assert_eq!(s.adb_port, 7000);
    assert!(warning.is_none());
}

#[test]
fn settings_defaults_and_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("sub").join("settings.toml");

    // Missing file: defaults, no warning.
    let (s, warning) = Settings::load(&file);
    assert_eq!(s.adb_port, 5137);
    assert_eq!(s.channel, Channel::Stable);
    assert!(s.stop_devices_on_quit);
    assert_eq!(s, Settings::default());
    assert!(warning.is_none());

    // Round trip.
    let changed = Settings {
        adb_port: 6000,
        channel: Channel::Beta,
        stop_devices_on_quit: false,
    };
    changed.save(&file).unwrap();
    assert_eq!(Settings::load(&file), (changed, None));

    // Unknown keys are ignored; missing keys take their default.
    std::fs::write(
        &file,
        "adb_port = 7000\nfuture_option = \"x\"\n[later]\na = 1\n",
    )
    .unwrap();
    let (s, warning) = Settings::load(&file);
    assert_eq!(s.adb_port, 7000);
    assert_eq!(s.channel, Channel::Stable);
    assert!(warning.is_none());

    // Invalid file: defaults plus a warning.
    std::fs::write(&file, "adb_port = \"not a number\"\n").unwrap();
    let (s, warning) = Settings::load(&file);
    assert_eq!(s, Settings::default());
    assert!(warning.is_some());
    std::fs::write(&file, "this is = = not toml").unwrap();
    assert!(Settings::load(&file).1.is_some());

    // The user's normal adb port and privileged ports are refused; every
    // warning is kept.
    for bad in [5037, 80, 1023] {
        std::fs::write(&file, format!("adb_port = {bad}\n")).unwrap();
        let (s, warning) = Settings::load(&file);
        assert_eq!(s.adb_port, 5137, "{bad}");
        assert!(warning.unwrap().contains(&bad.to_string()));
    }
    std::fs::write(&file, "adb_port = 5037\nchannel = \"nightly\"\n").unwrap();
    let w = Settings::load(&file).1.unwrap();
    assert!(w.contains("5037") && w.contains("nightly"), "{w}");

    // Saving is atomic: no temporary file is left behind.
    Settings::default().save(&file).unwrap();
    let names: Vec<_> = std::fs::read_dir(file.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("settings.toml")]);
}

#[cfg(unix)]
mod unix {
    use super::*;
    use aemu_emulator::pid_alive;
    use aemu_testkit::scripts::{argv, discovery_emulator, fake_adb};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    const WAIT: Duration = Duration::from_secs(10);
    const RUN_FOREVER: &str = "sleep 600 &\nwait";

    struct Harness {
        tmp: tempfile::TempDir,
        paths: AppPaths,
        run: PathBuf,
        adb_log: PathBuf,
        /// A free port per harness: tests run in parallel, each with its own
        /// private adb server port.
        adb_port: u16,
        handle: Option<CoreHandle>,
        seen: Vec<Event>,
    }

    fn private_dir(p: &Path) {
        std::fs::create_dir_all(p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    impl Harness {
        fn new() -> Harness {
            let tmp = tempfile::tempdir().unwrap();
            let paths = AppPaths::from_root(tmp.path().join("root"));
            paths.ensure_dirs().unwrap();
            let run = tmp.path().join("run");
            private_dir(&run);
            let bin = tmp.path().join("bin");
            private_dir(&bin);
            let (_, adb_log) = fake_adb(&bin, "exit 0");
            let adb_port = std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            std::fs::write(&paths.settings_file, format!("adb_port = {adb_port}\n")).unwrap();
            Harness {
                tmp,
                paths,
                run,
                adb_log,
                adb_port,
                handle: None,
                seen: vec![],
            }
        }

        fn bin(&self) -> PathBuf {
            self.tmp.path().join("bin")
        }

        fn pictures(&self) -> PathBuf {
            self.tmp.path().join("pictures")
        }

        fn options(&self, emulator_after: &str) -> CoreOptions {
            CoreOptions {
                skip_grpc: true,
                emulator_bin: Some(discovery_emulator(&self.bin(), &self.run, emulator_after)),
                adb_bin: Some(self.bin().join("adb")),
                discovery_dirs: Some(vec![self.run.clone()]),
                boot_timeout: Duration::from_secs(10),
                stop_grace: Duration::from_secs(1),
                pictures_dir: Some(self.pictures()),
                console_token_home: Some(self.tmp.path().join("home")),
                check_accel: false,
                sources: Some(vec![]),
                pick_ports: None,
                screen_poll_interval: Duration::from_millis(50),
            }
        }

        /// Options for a spawned device that talks to in-process fakes: the
        /// core is made to pick `console` and `grpc` (the fakes' ports) and
        /// connects over gRPC with the fake emulator's token `tok`.
        fn options_with_ports(&self, console: u16, grpc: u16) -> CoreOptions {
            let mut opts = self.options(RUN_FOREVER);
            opts.skip_grpc = false;
            opts.pick_ports = Some(Box::new(move |_| Some((console, grpc))));
            opts
        }

        fn write_console_token(&self, token: &str) {
            let home = self.tmp.path().join("home");
            std::fs::create_dir_all(&home).unwrap();
            std::fs::write(home.join(".emulator_console_auth_token"), token).unwrap();
        }

        /// `port.serial` of every discovery file in the run folder.
        fn console_ports(&self) -> Vec<u16> {
            std::fs::read_dir(&self.run)
                .unwrap()
                .filter_map(|e| {
                    let p = e.unwrap().path();
                    let name = p.file_name()?.to_str()?.to_string();
                    if !(name.starts_with("pid_") && name.ends_with(".ini")) {
                        return None;
                    }
                    let text = std::fs::read_to_string(&p).ok()?;
                    text.lines()
                        .find_map(|l| l.strip_prefix("port.serial="))
                        .and_then(|v| v.parse().ok())
                })
                .collect()
        }

        fn start(&mut self, opts: CoreOptions) {
            self.handle = Some(start_with(self.paths.clone(), Box::new(|| {}), opts));
        }

        fn handle(&self) -> &CoreHandle {
            self.handle.as_ref().unwrap()
        }

        fn send(&self, c: Command) {
            self.handle().commands.send(c).unwrap();
        }

        /// The next event matching `pred` (all events are kept in `seen`).
        fn wait_for(&mut self, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
            let deadline = Instant::now() + WAIT;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match self.handle().events.recv_timeout(left) {
                    Ok(e) => {
                        self.seen.push(e.clone());
                        if pred(&e) {
                            return e;
                        }
                    }
                    Err(_) => panic!("timed out waiting for {what}; saw {:#?}", self.seen),
                }
            }
        }

        /// Waits until the device list shows `id` in a wanted state; the
        /// latest list already received counts too.
        fn wait_state(&mut self, id: &str, want: impl Fn(&RunState) -> bool) -> RunState {
            let latest = self.seen.iter().rev().find_map(|e| state_in(e, id));
            if let Some(s) = latest.filter(&want) {
                return s;
            }
            let e = self.wait_for("a device state", |e| {
                state_in(e, id).as_ref().is_some_and(&want)
            });
            state_in(&e, id).unwrap()
        }

        fn wait_error(&mut self, title_part: &str) -> UserError {
            match self.wait_for(
                title_part,
                |e| matches!(e, Event::Error(u) if u.title.contains(title_part)),
            ) {
                Event::Error(u) => u,
                _ => unreachable!(),
            }
        }

        fn create(&self, name: &str) -> String {
            aemu_avd::create_avd(&self.paths.avd_home, &spec(name))
                .unwrap()
                .id
        }

        fn quit(&mut self, stop_devices: bool) {
            if !stop_devices {
                self.send(Command::UpdateSettings(Settings {
                    adb_port: self.adb_port,
                    channel: Channel::Stable,
                    stop_devices_on_quit: false,
                }));
                self.wait_for("settings", |e| matches!(e, Event::Settings { .. }));
            }
            self.send(Command::Quit);
            self.wait_for("QuitReady", |e| matches!(e, Event::QuitReady));
            self.handle.take().unwrap().join();
        }

        fn emulator_pid(&self, id: &str) -> u32 {
            std::fs::read_to_string(self.run.join(format!("{id}.pid")))
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        }

        /// A discovery file for `pid` naming AVD `id` of our AVD home.
        fn plant_discovery(&self, pid: u32, id: &str, extra: &str) {
            let f = self.run.join(format!("pid_{pid}.ini"));
            std::fs::write(
                &f,
                format!(
                    "avd.id={id}\navd.dir={}\n{}{extra}",
                    self.paths.avd_home.join(format!("{id}.avd")).display(),
                    if extra.contains("port.serial=") {
                        ""
                    } else {
                        "port.serial=1\n"
                    }
                ),
            )
            .unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            if let Some(h) = self.handle.take() {
                let _ = h.commands.send(Command::Quit);
                h.join();
            }
        }
    }

    fn spec(name: &str) -> AvdSpec {
        let profile = builtin_profiles()
            .into_iter()
            .find(|p| p.id == "pixel_9")
            .unwrap();
        AvdSpec {
            display_name: name.into(),
            kind: DeviceKind::Research,
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            ram_mb: profile.ram_mb,
            storage_gb: profile.storage_gb,
            cores: profile.cores,
            profile,
        }
    }

    fn state_in(e: &Event, id: &str) -> Option<RunState> {
        match e {
            Event::Devices(list) => list.iter().find(|d| d.id == id).map(|d| d.state.clone()),
            _ => None,
        }
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn sleeper() -> std::process::Child {
        std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap()
    }

    fn kill_group(pid: u32) {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .status();
    }

    fn wait_dead(pid: u32) -> bool {
        let deadline = Instant::now() + WAIT;
        while pid_alive(pid) {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }

    #[test]
    fn create_then_list_device() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        h.wait_for(
            "initial list",
            |e| matches!(e, Event::Devices(l) if l.is_empty()),
        );
        h.send(Command::CreateDevice(spec("My Pixel")));
        let created = h.wait_for("the create answer", |e| {
            matches!(e, Event::DeviceCreated(_))
        });
        assert!(matches!(created, Event::DeviceCreated(Ok(id)) if !id.is_empty()));
        let e = h.wait_for(
            "the new device",
            |e| matches!(e, Event::Devices(l) if !l.is_empty()),
        );
        let Event::Devices(list) = e else {
            unreachable!()
        };
        assert_eq!(list.len(), 1);
        let d = &list[0];
        assert_eq!(d.display_name, "My Pixel");
        assert_eq!(d.kind, DeviceKind::Research);
        assert_eq!(d.form_factor, FormFactor::Phone);
        assert_eq!(
            (d.api_level.as_str(), d.android_version.as_str()),
            ("36", "16")
        );
        assert_eq!(d.resolution, (1080, 2424));
        assert_eq!(d.state, RunState::Stopped);
        assert!(d.disk_bytes > 0);
        h.quit(true);
    }

    #[test]
    fn start_runs_through_states() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        let states: Vec<RunState> = h.seen.iter().filter_map(|e| state_in(e, &id)).collect();
        let pos = |s: RunState| states.iter().position(|x| *x == s).unwrap();
        assert!(pos(RunState::Starting) < pos(RunState::Booting));
        assert!(pos(RunState::Booting) < pos(RunState::Running));
        // last_used was recorded on start.
        let avd = aemu_avd::list_avds(&h.paths.avd_home).remove(0);
        assert!(avd.meta.last_used.is_some());
        // The private adb server was started lazily on our port.
        let adb = argv(&h.adb_log);
        assert!(
            adb.windows(3)
                .any(|w| w == ["-P", &h.adb_port.to_string(), "start-server"]),
            "{adb:?}"
        );

        h.send(Command::StopDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopping);
        h.wait_state(&id, |s| *s == RunState::Stopped);
        h.quit(true);
    }

    #[test]
    fn edit_refused_while_running() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        h.send(Command::EditDevice {
            id: id.clone(),
            display_name: "New".into(),
            ram_mb: 4096,
            cores: 2,
            storage_gb: 8,
        });
        let e = h.wait_error("Stop the device to edit");
        assert!(e.next_step.contains("Phone"), "{e:?}");
        h.send(Command::DeleteDevice(id.clone()));
        h.wait_error("Stop the device to delete");
        h.send(Command::CloneDevice {
            id: id.clone(),
            new_name: "Copy".into(),
        });
        h.wait_error("Stop the device to clone");
        h.quit(true);
        assert_eq!(aemu_avd::list_avds(&h.paths.avd_home).len(), 1);
    }

    #[test]
    fn locked_device_is_refused_with_files_in_use() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        std::fs::write(
            h.paths
                .avd_home
                .join(format!("{id}.avd"))
                .join("hardware-qemu.ini.lock"),
            "",
        )
        .unwrap();
        h.start(h.options(RUN_FOREVER));
        h.send(Command::DeleteDevice(id.clone()));
        let e = h.wait_error("files are still in use");
        assert!(e.next_step.contains("wait a moment"), "{e:?}");
        h.quit(true);
        assert_eq!(aemu_avd::list_avds(&h.paths.avd_home).len(), 1);
    }

    #[test]
    fn rediscovers_running_device_from_discovery_file() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        let mut child = sleeper();
        h.plant_discovery(child.id(), &id, "");
        h.start(h.options(RUN_FOREVER));
        let first = h.wait_for("first device list", |e| matches!(e, Event::Devices(_)));
        assert_eq!(state_in(&first, &id), Some(RunState::Running));
        h.quit(true);
        // Quit tries to stop it (no gRPC, no console here) but never signals
        // a pid taken from a discovery file.
        assert!(pid_alive(child.id()));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn attached_device_stop_never_signals_discovery_pid() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        let mut child = sleeper();
        h.plant_discovery(child.id(), &id, "");
        h.start(h.options(RUN_FOREVER));
        h.wait_state(&id, |s| *s == RunState::Running);
        h.send(Command::StopDevice(id.clone()));
        let e = h.wait_error("Couldn't stop Phone");
        assert_eq!(
            e.next_step,
            "Close it from the emulator or restart your computer."
        );
        h.wait_state(&id, |s| *s == RunState::Running);
        std::thread::sleep(Duration::from_millis(300));
        let alive = pid_alive(child.id()) && child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(alive, "the discovery pid was signalled");
        h.quit(true);
    }

    #[test]
    fn unexpected_exit_marks_failed() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options("echo 'qemu: fatal: boom' >&2\nsleep 2\nexit 3"));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        let failed = h.wait_state(&id, |s| matches!(s, RunState::Failed(_)));
        assert_eq!(
            failed,
            RunState::Failed("The emulator stopped unexpectedly".into())
        );
        let e = h
            .seen
            .iter()
            .find_map(|e| match e {
                Event::Error(u) if u.title == "Phone stopped unexpectedly" => Some(u.clone()),
                _ => None,
            })
            .expect("an error event");
        assert!(e.details.contains("qemu: fatal: boom"), "{e:?}");
        // A failed device can be edited and started again.
        h.send(Command::EditDevice {
            id: id.clone(),
            display_name: "Renamed".into(),
            ram_mb: 2048,
            cores: 2,
            storage_gb: 8,
        });
        h.wait_for(
            "the edit",
            |e| matches!(e, Event::Devices(l) if l.iter().any(|d| d.display_name == "Renamed")),
        );
        h.quit(true);
    }

    #[test]
    fn quit_stops_spawned_devices() {
        let mut h = Harness::new();
        let a = h.create("A");
        let b = h.create("B");
        h.start(h.options(RUN_FOREVER));
        for id in [&a, &b] {
            h.send(Command::StartDevice {
                id: id.clone(),
                cold_boot: false,
                snapshot: None,
            });
        }
        h.wait_state(&a, |s| *s == RunState::Running);
        h.wait_state(&b, |s| *s == RunState::Running);
        let pids = [h.emulator_pid(&a), h.emulator_pid(&b)];
        assert!(pids.iter().all(|p| pid_alive(*p)));
        h.quit(true);
        for p in pids {
            assert!(wait_dead(p), "emulator {p} survived quit");
        }
        assert!(argv(&h.adb_log).contains(&"kill-server".to_string()));
    }

    #[test]
    fn quit_without_stop_leaves_device_running() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        // The emulator writes again after the app's runtime is gone.
        h.start(h.options("sleep 1\necho after-quit\necho after-quit-err >&2\nsleep 600 &\nwait"));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        let pid = h.emulator_pid(&id);
        h.quit(false);
        std::thread::sleep(Duration::from_millis(2000));
        let alive = pid_alive(pid);
        kill_group(pid);
        assert!(alive, "the detached emulator was stopped");
    }

    #[test]
    fn bad_commands_become_errors_and_the_core_keeps_going() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: "nope".into(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_error("Device not found");
        h.send(Command::Screenshot("nope".into()));
        h.wait_error("isn't running");
        h.send(Command::Touch {
            id: "nope".into(),
            x: 1,
            y: 1,
            pressed: true,
        });
        h.wait_error("isn't running");
        h.send(Command::CreateDevice(spec("   ")));
        let answer = h.wait_for("the create answer", |e| {
            matches!(e, Event::DeviceCreated(_))
        });
        assert!(
            matches!(answer, Event::DeviceCreated(Err(u)) if u.title.contains("name can't be used"))
        );
        // The failure is answered once, not also as a generic error.
        assert!(
            !h.seen
                .iter()
                .any(|e| matches!(e, Event::Error(u) if u.title.contains("name can't be used")))
        );
        assert!(
            !argv(&h.adb_log).contains(&"start-server".to_string()),
            "adb started too early for this test"
        );
        h.send(Command::CopyToolsEnv);
        let e = h.wait_for("clipboard", |e| matches!(e, Event::Clipboard(_)));
        let want = format!("ADB_SERVER_SOCKET=tcp:127.0.0.1:{}", h.adb_port);
        assert!(matches!(e, Event::Clipboard(t) if t == want));
        // Our server runs before the user's adb is pointed at its port, so
        // their adb never starts a server there with their keys.
        assert!(
            argv(&h.adb_log).contains(&"start-server".to_string()),
            "{:?}",
            argv(&h.adb_log)
        );
        h.quit(true);
    }

    #[test]
    fn components_view_from_a_fake_source_and_license_accept() {
        use aemu_sdk::{Archive, RemotePackage, Repository, SysImgDetails};
        use futures::future::BoxFuture;

        struct Fake;
        impl ComponentSource for Fake {
            fn name(&self) -> &str {
                "fake"
            }
            fn fetch<'a>(
                &'a self,
                _c: &'a reqwest::Client,
            ) -> BoxFuture<'a, Result<Repository, aemu_sdk::SdkError>> {
                let abi = aemu_platform::Host::current().image_abi().to_string();
                Box::pin(async move {
                    Ok(Repository {
                        licenses: vec![License {
                            id: "android-sdk-license".into(),
                            text: "Terms".into(),
                        }],
                        packages: vec![RemotePackage {
                            path: format!("system-images;android-36;google_apis;{abi}"),
                            display_name: "Google APIs".into(),
                            revision: Revision {
                                major: 1,
                                ..Default::default()
                            },
                            channel: Channel::Stable,
                            license_ref: Some("android-sdk-license".into()),
                            dependencies: vec![],
                            archives: vec![Archive {
                                host_os: None,
                                host_arch: None,
                                size: 1234,
                                sha1: "a".repeat(40),
                                url: "https://dl.google.com/android/repository/x.zip".into(),
                            }],
                            sys_img: Some(SysImgDetails {
                                api_level: "36".into(),
                                tags: vec!["google_apis".into()],
                                abi,
                                extension_level: None,
                            }),
                            obsolete: false,
                        }],
                    })
                })
            }
        }

        let mut h = Harness::new();
        let mut opts = h.options(RUN_FOREVER);
        opts.sources = Some(vec![Box::new(Fake)]);
        h.start(opts);
        let first = h.wait_for("local view", |e| matches!(e, Event::Components(_)));
        let Event::Components(v) = first else {
            unreachable!()
        };
        assert_eq!(v.missing_base, vec!["emulator", "platform-tools"]);
        assert!(v.images.is_empty());

        h.send(Command::RefreshComponents);
        let e = h.wait_for(
            "refreshed view",
            |e| matches!(e, Event::Components(v) if !v.images.is_empty()),
        );
        let Event::Components(v) = e else {
            unreachable!()
        };
        let img = &v.images[0];
        assert_eq!(img.kind, DeviceKind::Research);
        assert_eq!(
            (img.api_level.as_str(), img.android_version.as_str()),
            ("36", "16")
        );
        assert_eq!(
            (img.installed, img.size, img.tablet_image),
            (false, 1234, false)
        );
        assert_eq!(v.licenses_pending.len(), 1);
        assert_eq!(img.abi, aemu_platform::Host::current().image_abi());

        // Without the license the install ends at once, under the asked path.
        let path = img.package_path.clone();
        h.send(Command::InstallComponent(path.clone()));
        let e = h.wait_for("the install ending", |e| {
            matches!(e, Event::ComponentProgress(ComponentEvent::Failed { .. }))
        });
        assert!(matches!(
            e,
            Event::ComponentProgress(ComponentEvent::Failed { path: p, .. }) if p == path
        ));

        h.send(Command::AcceptLicense("android-sdk-license".into()));
        h.wait_for(
            "license accepted",
            |e| matches!(e, Event::Components(v) if v.licenses_pending.is_empty()),
        );
        h.send(Command::AcceptLicense("unknown".into()));
        h.wait_error("License not found");
        h.quit(true);
    }

    #[test]
    fn attached_device_over_grpc_streams_screenshots_and_stops_with_shutdown() {
        use aemu_testkit::fake_grpc::{FAKE_PNG, start};
        const TOKEN: &str = "tok-core";

        let rt = tokio::runtime::Runtime::new().unwrap();
        let (port, fake, _task) = rt.block_on(start(TOKEN));
        let mut h = Harness::new();
        let id = h.create("Phone");
        let mut child = sleeper();
        h.plant_discovery(
            child.id(),
            &id,
            &format!("grpc.port={port}\ngrpc.token={TOKEN}\n"),
        );
        let mut opts = h.options(RUN_FOREVER);
        opts.skip_grpc = false;
        h.start(opts);
        h.wait_state(&id, |s| *s == RunState::Running);

        h.send(Command::OpenStream {
            id: id.clone(),
            width: 4,
            height: 2,
        });
        h.wait_for("a frame", |e| matches!(e, Event::FrameReady(i) if *i == id));
        let (seq, frame) = h.handle().frames.latest(&id).unwrap();
        assert!(seq >= 1);
        assert_eq!((frame.width, frame.height, frame.rgb.len()), (4, 2, 24));

        h.send(Command::Screenshot(id.clone()));
        let saved = h.wait_for("the screenshot", |e| matches!(e, Event::Saved { .. }));
        let Event::Saved { what, path } = saved else {
            unreachable!()
        };
        assert_eq!(what, "Screenshot");
        assert_eq!(path.parent().unwrap(), h.pictures().join("AndroidEmulator"));
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            name.starts_with(&format!("{id}-")) && name.ends_with(".png"),
            "{name}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), FAKE_PNG);

        h.send(Command::Key {
            id: id.clone(),
            key: KeyPress::Back,
        });
        h.send(Command::Rotate(id.clone()));

        // The sleeper ignores the shutdown request and there is no console:
        // the core must report it and leave the process alone.
        h.send(Command::StopDevice(id.clone()));
        h.wait_error("Couldn't stop Phone");
        let calls = fake.calls();
        assert!(calls.contains(&"send_key key=\"GoBack\" text=\"\" type=2".to_string()));
        assert!(calls.contains(&"set_physical_model target=1 [0.0, 0.0, -90.0]".to_string()));
        assert!(calls.contains(&"set_vm_state 5".to_string()), "{calls:?}");
        let alive = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(alive);
        h.quit(true);
    }

    #[test]
    fn components_view_offers_only_base_images_from_real_fixtures() {
        use aemu_sdk::{Repository, parse_repository, sys_img_url};
        use futures::future::BoxFuture;

        struct Fixture(&'static str);
        impl ComponentSource for Fixture {
            fn name(&self) -> &str {
                self.0
            }
            fn fetch<'a>(
                &'a self,
                _c: &'a reqwest::Client,
            ) -> BoxFuture<'a, Result<Repository, aemu_sdk::SdkError>> {
                Box::pin(async move {
                    let path = format!(
                        "{}/../aemu-sdk/tests/fixtures/sys-img-{}.xml",
                        env!("CARGO_MANIFEST_DIR"),
                        self.0
                    );
                    let xml = std::fs::read_to_string(path).unwrap();
                    parse_repository(&xml, &sys_img_url(self.0))
                })
            }
        }

        let mut h = Harness::new();
        let mut opts = h.options(RUN_FOREVER);
        opts.sources = Some(vec![
            Box::new(Fixture("google_apis")),
            Box::new(Fixture("google_apis_playstore")),
        ]);
        h.start(opts);
        h.send(Command::RefreshComponents);
        let e = h.wait_for(
            "refreshed view",
            |e| matches!(e, Event::Components(v) if !v.images.is_empty()),
        );
        let Event::Components(v) = e else {
            unreachable!()
        };
        let abi = aemu_platform::Host::current().image_abi();
        for kind in [DeviceKind::PlayStore, DeviceKind::Research] {
            let imgs: Vec<&ImageChoice> = v.images.iter().filter(|i| i.kind == kind).collect();
            assert!(
                imgs.iter().any(|i| i.package_path
                    == format!("system-images;android-36;{};{abi}", kind.tag_id())),
                "{kind:?}: {imgs:#?}"
            );
            let mut apis: Vec<&str> = imgs.iter().map(|i| i.api_level.as_str()).collect();
            let n = apis.len();
            apis.sort();
            apis.dedup();
            assert_eq!(
                apis.len(),
                n,
                "duplicate API levels for {kind:?}: {imgs:#?}"
            );
            for i in imgs {
                let seg: Vec<&str> = i.package_path.split(';').collect();
                assert_eq!(seg[2], kind.tag_id(), "{i:?}");
                assert_eq!(seg[1], format!("android-{}", i.api_level), "{i:?}");
                assert!(!i.tablet_image);
                assert_eq!(i.channel, Channel::Stable);
            }
        }
        h.quit(true);
    }

    #[test]
    fn restart_spawned_device_boots_it_again() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        let first = h.emulator_pid(&id);
        h.send(Command::RestartDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopped);
        h.wait_state(&id, |s| *s == RunState::Running);
        assert!(wait_dead(first));
        assert_ne!(h.emulator_pid(&id), first);
        h.quit(true);
    }

    #[test]
    fn restart_attached_device_starts_it_again_after_it_stopped() {
        use aemu_testkit::fake_grpc::start;
        const TOKEN: &str = "tok-restart";

        let rt = tokio::runtime::Runtime::new().unwrap();
        let (port, _fake, _task) = rt.block_on(start(TOKEN));
        let mut h = Harness::new();
        let id = h.create("Phone");
        let mut child = sleeper();
        h.plant_discovery(
            child.id(),
            &id,
            &format!("grpc.port={port}\ngrpc.token={TOKEN}\n"),
        );
        let mut opts = h.options(RUN_FOREVER);
        opts.skip_grpc = false;
        opts.stop_grace = Duration::from_secs(5);
        h.start(opts);
        h.wait_state(&id, |s| *s == RunState::Running);
        h.send(Command::RestartDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopping);
        // The emulator obeys the shutdown request.
        let _ = child.kill();
        let _ = child.wait();
        h.wait_state(&id, |s| *s == RunState::Stopped);
        // Restart then starts it again (this fake emulator has no gRPC
        // server, so it cannot get further than Booting).
        h.wait_state(&id, |s| *s == RunState::Starting);
        h.quit(true);
    }

    #[test]
    fn adb_server_we_did_not_start_is_left_running() {
        let mut h = Harness::new();
        // Someone else's adb server already listens on the configured port.
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = other.local_addr().unwrap().port();
        std::fs::write(&h.paths.settings_file, format!("adb_port = {port}\n")).unwrap();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        h.quit(true);
        let adb = argv(&h.adb_log);
        assert!(adb.contains(&"start-server".to_string()), "{adb:?}");
        assert!(!adb.contains(&"kill-server".to_string()), "{adb:?}");
    }

    #[test]
    fn clone_and_delete_finish_in_the_background() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::CloneDevice {
            id: id.clone(),
            new_name: "Copy".into(),
        });
        h.wait_for(
            "the clone",
            |e| matches!(e, Event::Devices(l) if l.len() == 2),
        );
        h.send(Command::DeleteDevice(id.clone()));
        let e = h.wait_for(
            "the delete",
            |e| matches!(e, Event::Devices(l) if l.len() == 1),
        );
        let Event::Devices(l) = e else { unreachable!() };
        assert_eq!(l[0].display_name, "Copy");
        h.quit(true);
    }

    #[test]
    fn reopening_a_stream_delivers_frames_again() {
        use aemu_testkit::fake_grpc::start;
        const TOKEN: &str = "tok-frames";

        let rt = tokio::runtime::Runtime::new().unwrap();
        let (port, fake, _task) = rt.block_on(start(TOKEN));
        fake.hold_streams
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut h = Harness::new();
        let id = h.create("Phone");
        let mut child = sleeper();
        h.plant_discovery(
            child.id(),
            &id,
            &format!("grpc.port={port}\ngrpc.token={TOKEN}\n"),
        );
        let mut opts = h.options(RUN_FOREVER);
        opts.skip_grpc = false;
        h.start(opts);
        h.wait_state(&id, |s| *s == RunState::Running);
        let open = Command::OpenStream {
            id: id.clone(),
            width: 4,
            height: 2,
        };
        // The UI does not read the first frame before reopening.
        h.send(open.clone());
        h.wait_for("a frame", |e| matches!(e, Event::FrameReady(i) if *i == id));
        h.send(open);
        h.wait_for(
            "a frame after reopening",
            |e| matches!(e, Event::FrameReady(i) if *i == id),
        );
        let (seq, _) = h.handle().frames.latest(&id).unwrap();
        assert!(
            seq <= 3,
            "the reopened stream continued the old sequence: {seq}"
        );
        let _ = child.kill();
        let _ = child.wait();
        h.quit(true);
    }

    fn base_settings(h: &Harness) -> Settings {
        Settings {
            adb_port: h.adb_port,
            ..Settings::default()
        }
    }

    #[test]
    fn settings_event_at_startup() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let e = h.wait_for("settings", |e| matches!(e, Event::Settings { .. }));
        let Event::Settings {
            settings,
            restart_required,
        } = e
        else {
            unreachable!()
        };
        assert_eq!(settings.adb_port, h.adb_port);
        assert!(!restart_required);
        h.quit(true);
    }

    #[test]
    fn update_settings_saves_and_applies() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let new = Settings {
            channel: Channel::Beta,
            stop_devices_on_quit: false,
            ..base_settings(&h)
        };
        h.send(Command::UpdateSettings(new.clone()));
        let e = h.wait_for(
            "settings",
            |e| matches!(e, Event::Settings { settings, .. } if settings.channel == Channel::Beta),
        );
        let Event::Settings {
            settings,
            restart_required,
        } = e
        else {
            unreachable!()
        };
        assert_eq!(settings, new);
        assert!(!restart_required, "channel and quit apply live");
        assert_eq!(Settings::load(&h.paths.settings_file), (new.clone(), None));

        // A different adb port is saved but needs a restart.
        let moved = Settings {
            adb_port: new.adb_port.wrapping_add(1).max(1024),
            ..new
        };
        h.send(Command::UpdateSettings(moved.clone()));
        let e = h.wait_for("settings", |e| {
            matches!(e, Event::Settings { settings, .. } if settings.adb_port == moved.adb_port)
        });
        assert!(matches!(
            e,
            Event::Settings {
                restart_required: true,
                ..
            }
        ));
        h.quit(false);
    }

    #[test]
    fn update_settings_rejects_bad_port() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let before = std::fs::read_to_string(&h.paths.settings_file).unwrap();
        for port in [5037, 80] {
            h.send(Command::UpdateSettings(Settings {
                adb_port: port,
                ..base_settings(&h)
            }));
            h.wait_error("settings");
        }
        assert_eq!(
            std::fs::read_to_string(&h.paths.settings_file).unwrap(),
            before
        );
        h.quit(true);
    }

    #[test]
    fn refresh_result_is_typed() {
        use aemu_sdk::{Repository, SdkError};
        use futures::future::BoxFuture;

        struct Source(bool);
        impl ComponentSource for Source {
            fn name(&self) -> &str {
                "fake"
            }
            fn fetch<'a>(
                &'a self,
                _c: &'a reqwest::Client,
            ) -> BoxFuture<'a, Result<Repository, SdkError>> {
                let ok = self.0;
                Box::pin(async move {
                    if ok {
                        Ok(Repository {
                            licenses: vec![],
                            packages: vec![],
                        })
                    } else {
                        Err(SdkError::Network("offline".into()))
                    }
                })
            }
        }

        for ok in [false, true] {
            let mut h = Harness::new();
            let mut opts = h.options(RUN_FOREVER);
            opts.sources = Some(vec![Box::new(Source(ok))]);
            h.start(opts);
            h.send(Command::RefreshComponents);
            let e = h.wait_for("refresh result", |e| {
                matches!(e, Event::ComponentsRefreshed(_))
            });
            let Event::ComponentsRefreshed(r) = e else {
                unreachable!()
            };
            assert_eq!(r.is_ok(), ok);
            if let Err(u) = r {
                assert!(u.details.contains("offline"));
            }
            h.quit(true);
        }
    }

    #[test]
    fn check_accel_without_emulator_says_so() {
        let mut h = Harness::new();
        let mut opts = h.options(RUN_FOREVER);
        opts.emulator_bin = Some(h.tmp.path().join("missing-emulator"));
        h.start(opts);
        h.send(Command::CheckAccel);
        h.wait_error("emulator isn't installed");
        h.quit(true);
    }

    #[test]
    fn summary_has_hardware_values() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        let e = h.wait_for(
            "the device",
            |e| matches!(e, Event::Devices(l) if !l.is_empty()),
        );
        let Event::Devices(list) = e else {
            unreachable!()
        };
        let want = spec("Phone");
        let d = list.iter().find(|d| d.id == id).unwrap();
        assert_eq!(d.ram_mb, Some(want.ram_mb));
        assert_eq!(d.cores, Some(want.cores));
        assert_eq!(d.storage_gb, Some(want.storage_gb));
        h.quit(true);
    }

    #[test]
    fn refresh_and_settings_answer_while_a_download_is_in_progress() {
        use aemu_sdk::{Archive, RemotePackage, Repository};
        use futures::future::BoxFuture;
        use std::sync::mpsc;

        // A download server that accepts and then never answers.
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let (accepted_tx, accepted) = mpsc::channel();
        std::thread::spawn(move || {
            let mut held = vec![];
            while let Ok((sock, _)) = server.accept() {
                held.push(sock);
                let _ = accepted_tx.send(());
            }
        });

        struct Slow(u16);
        impl ComponentSource for Slow {
            fn name(&self) -> &str {
                "slow"
            }
            fn fetch<'a>(
                &'a self,
                _c: &'a reqwest::Client,
            ) -> BoxFuture<'a, Result<Repository, aemu_sdk::SdkError>> {
                let url = format!("http://127.0.0.1:{}/emulator.zip", self.0);
                Box::pin(async move {
                    Ok(Repository {
                        licenses: vec![],
                        packages: vec![RemotePackage {
                            path: "emulator".into(),
                            display_name: "Android Emulator".into(),
                            revision: Revision {
                                major: 1,
                                ..Default::default()
                            },
                            channel: Channel::Stable,
                            license_ref: None,
                            dependencies: vec![],
                            archives: vec![Archive {
                                host_os: None,
                                host_arch: None,
                                size: 1000,
                                sha1: "a".repeat(40),
                                url,
                            }],
                            sys_img: None,
                            obsolete: false,
                        }],
                    })
                })
            }
        }

        let mut h = Harness::new();
        let mut opts = h.options(RUN_FOREVER);
        opts.sources = Some(vec![Box::new(Slow(port))]);
        h.start(opts);
        h.send(Command::RefreshComponents);
        h.wait_for("the first refresh", |e| {
            matches!(e, Event::ComponentsRefreshed(Ok(())))
        });
        h.send(Command::InstallComponent("emulator".into()));
        accepted
            .recv_timeout(WAIT)
            .expect("the download never started");

        // The download hangs; the component list and the settings still answer.
        h.send(Command::RefreshComponents);
        h.wait_for("a refresh during the download", |e| {
            matches!(e, Event::ComponentsRefreshed(Ok(())))
        });
        h.send(Command::UpdateSettings(Settings {
            channel: Channel::Beta,
            ..base_settings(&h)
        }));
        h.wait_for(
            "settings during the download",
            |e| matches!(e, Event::Settings { settings, .. } if settings.channel == Channel::Beta),
        );
        h.send(Command::CancelInstall("emulator".into()));
        h.wait_for("the cancelled install", |e| {
            matches!(e, Event::ComponentProgress(ComponentEvent::Failed { path, .. }) if path == "emulator")
        });
        h.quit(true);
    }

    #[test]
    fn spawned_device_boots_over_grpc_and_takes_input() {
        use aemu_testkit::fake_grpc::start;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (grpc, fake, _task) = rt.block_on(start("tok"));
        let console = free_port();
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options_with_ports(console, grpc));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        let states: Vec<RunState> = h.seen.iter().filter_map(|e| state_in(e, &id)).collect();
        let pos = |s: RunState| states.iter().position(|x| *x == s).unwrap();
        assert!(pos(RunState::Starting) < pos(RunState::Booting));
        assert!(pos(RunState::Booting) < pos(RunState::Running));

        h.send(Command::Key {
            id: id.clone(),
            key: KeyPress::Home,
        });
        h.send(Command::Touch {
            id: id.clone(),
            x: 10,
            y: 20,
            pressed: true,
        });
        let deadline = Instant::now() + WAIT;
        loop {
            let calls = fake.calls();
            let key = calls.contains(&"send_key key=\"GoHome\" text=\"\" type=2".to_string());
            let touch = calls.iter().any(|c| c.starts_with("send_touch 10 20"));
            if key && touch {
                break;
            }
            assert!(Instant::now() < deadline, "input never arrived: {calls:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
        h.quit(true);
        assert!(fake.calls().contains(&"set_vm_state 5".to_string()));
    }

    /// Starts a device wired to a fake emulator whose touch replies take 5 ms.
    fn slow_touch_device() -> (Harness, String, aemu_testkit::fake_grpc::Fake) {
        use aemu_testkit::fake_grpc::start;
        let rt = Box::leak(Box::new(tokio::runtime::Runtime::new().unwrap()));
        let (grpc, fake, _task) = rt.block_on(start("tok"));
        fake.touch_delay_ms
            .store(5, std::sync::atomic::Ordering::SeqCst);
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options_with_ports(free_port(), grpc));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        (h, id, fake)
    }

    fn touches(fake: &aemu_testkit::fake_grpc::Fake) -> Vec<String> {
        fake.calls()
            .into_iter()
            .filter(|c| c.starts_with("send_touch"))
            .collect()
    }

    fn wait_for_release(fake: &aemu_testkit::fake_grpc::Fake) {
        let deadline = Instant::now() + WAIT;
        while !touches(fake).iter().any(|c| c.ends_with("pressure=0")) {
            assert!(Instant::now() < deadline, "no release: {:?}", touches(fake));
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn coalescing_keeps_press_and_release() {
        let (mut h, id, fake) = slow_touch_device();
        let touch = |x: i32, pressed: bool| Command::Touch {
            id: id.clone(),
            x,
            y: 7,
            pressed,
        };
        h.send(touch(0, true));
        for x in 1..=200 {
            h.send(touch(x, true));
        }
        h.send(touch(200, false));
        wait_for_release(&fake);
        let t = touches(&fake);
        assert!(
            t.len() < 200,
            "moves were not coalesced: {} touches",
            t.len()
        );
        assert_eq!(t.first().unwrap(), "send_touch 0 7 pressure=1024");
        assert_eq!(t.last().unwrap(), "send_touch 200 7 pressure=0");
        assert_eq!(
            t[t.len() - 2],
            "send_touch 200 7 pressure=1024",
            "the last move must come right before the release"
        );
        h.quit(true);
    }

    #[test]
    fn scroll_command_becomes_a_wheel_event() {
        let (mut h, id, fake) = slow_touch_device();
        h.send(Command::Scroll {
            id: id.clone(),
            dx: 0,
            dy: 240,
        });
        let deadline = Instant::now() + WAIT;
        while !fake
            .calls()
            .contains(&"inject_wheel dx=0 dy=240 display=0".to_string())
        {
            assert!(Instant::now() < deadline, "no wheel: {:?}", fake.calls());
            std::thread::sleep(Duration::from_millis(20));
        }
        h.quit(true);
    }

    #[test]
    fn a_wheel_event_is_a_barrier_between_touch_moves() {
        let (mut h, id, fake) = slow_touch_device();
        let touch = |x: i32, pressed: bool| Command::Touch {
            id: id.clone(),
            x,
            y: 7,
            pressed,
        };
        h.send(touch(0, true));
        for x in 1..=20 {
            h.send(touch(x, true));
        }
        h.send(Command::Scroll {
            id: id.clone(),
            dx: 0,
            dy: 120,
        });
        for x in 21..=40 {
            h.send(touch(x, true));
        }
        h.send(touch(40, false));
        wait_for_release(&fake);
        let calls = fake.calls();
        let wheel = calls
            .iter()
            .position(|c| c.starts_with("inject_wheel"))
            .expect("the wheel event was dropped");
        // Only moves sent before the wheel event (x <= 20) may come before it.
        let x_of = |c: &String| -> Option<i32> {
            c.strip_prefix("send_touch ")?
                .split(' ')
                .next()?
                .parse()
                .ok()
        };
        assert!(
            calls[..wheel].iter().filter_map(x_of).all(|x| x <= 20),
            "{calls:?}"
        );
        assert!(
            calls[wheel..]
                .iter()
                .any(|c| c.starts_with("send_touch 40"))
        );
        h.quit(true);
    }

    #[test]
    fn queued_wheel_events_are_merged_and_stay_before_a_later_touch() {
        let (mut h, id, fake) = slow_touch_device();
        fake.wheel_delay_ms
            .store(20, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..50 {
            h.send(Command::Scroll {
                id: id.clone(),
                dx: 0,
                dy: 10,
            });
        }
        h.send(Command::Touch {
            id: id.clone(),
            x: 9,
            y: 9,
            pressed: true,
        });
        let deadline = Instant::now() + WAIT;
        while !fake.calls().iter().any(|c| c.starts_with("send_touch 9")) {
            assert!(Instant::now() < deadline, "no touch: {:?}", fake.calls());
            std::thread::sleep(Duration::from_millis(20));
        }
        let calls = fake.calls();
        let wheels: Vec<i32> = calls
            .iter()
            .filter_map(|c| {
                c.strip_prefix("inject_wheel dx=0 dy=")?
                    .split(' ')
                    .next()?
                    .parse()
                    .ok()
            })
            .collect();
        assert!(
            wheels.len() < 10,
            "not merged: {} wheel calls",
            wheels.len()
        );
        assert_eq!(wheels.iter().sum::<i32>(), 500, "{wheels:?}");
        let touch = calls
            .iter()
            .position(|c| c.starts_with("send_touch 9"))
            .unwrap();
        let last_wheel = calls
            .iter()
            .rposition(|c| c.starts_with("inject_wheel"))
            .unwrap();
        assert!(last_wheel < touch, "{calls:?}");
        h.quit(true);
    }

    #[test]
    fn a_tap_is_never_coalesced() {
        let (mut h, id, fake) = slow_touch_device();
        for pressed in [true, false] {
            h.send(Command::Touch {
                id: id.clone(),
                x: 3,
                y: 4,
                pressed,
            });
        }
        wait_for_release(&fake);
        assert_eq!(
            touches(&fake),
            vec!["send_touch 3 4 pressure=1024", "send_touch 3 4 pressure=0"]
        );
        h.quit(true);
    }

    #[test]
    fn an_ended_screen_stream_is_reported_and_reopened() {
        use aemu_testkit::fake_grpc::start;
        let rt = tokio::runtime::Runtime::new().unwrap();
        // The fake's streams end after their frames.
        let (grpc, fake, _task) = rt.block_on(start("tok"));
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options_with_ports(free_port(), grpc));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        h.send(Command::OpenStream {
            id: id.clone(),
            width: 4,
            height: 2,
        });
        h.wait_for("a frame", |e| matches!(e, Event::FrameReady(i) if *i == id));
        assert!(h.handle().frames.latest(&id).is_some());
        h.wait_for(
            "the end of the stream",
            |e| matches!(e, Event::StreamEnded(i) if *i == id),
        );
        // Read what is there (the UI's contract), so the next frame is announced.
        let _ = h.handle().frames.latest(&id);
        h.wait_for(
            "a frame of the reopened stream",
            |e| matches!(e, Event::FrameReady(i) if *i == id),
        );
        let opened = fake
            .calls()
            .iter()
            .filter(|c| c.starts_with("stream_screenshot"))
            .count();
        assert!(
            opened >= 2,
            "the stream was not reopened: {:?}",
            fake.calls()
        );

        // A closed stream is not reopened.
        h.send(Command::CloseStream(id.clone()));
        std::thread::sleep(Duration::from_millis(300));
        let before = fake.calls().len();
        std::thread::sleep(Duration::from_millis(1500));
        let reopened = fake.calls()[before..]
            .iter()
            .any(|c| c.starts_with("stream_screenshot"));
        assert!(!reopened, "a closed stream was reopened");
        h.quit(true);
    }

    #[test]
    fn two_devices_started_together_get_distinct_ports() {
        let mut h = Harness::new();
        let ids: Vec<String> = (0..4).map(|i| h.create(&format!("D{i}"))).collect();
        h.start(h.options(RUN_FOREVER));
        for id in &ids {
            h.send(Command::StartDevice {
                id: id.clone(),
                cold_boot: false,
                snapshot: None,
            });
        }
        for id in &ids {
            h.wait_state(id, |s| *s == RunState::Running);
        }
        let mut ports = h.console_ports();
        assert_eq!(ports.len(), ids.len(), "{ports:?}");
        ports.sort();
        ports.dedup();
        assert_eq!(ports.len(), ids.len(), "two devices share a console port");
        h.quit(true);
    }

    #[test]
    fn start_retries_with_other_ports_when_the_picked_ones_were_taken() {
        // Someone takes the first gRPC port between the pick and the launch.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_grpc = taken.local_addr().unwrap().port();
        let (first_console, second_console, second_grpc) = (free_port(), free_port(), free_port());
        let mut h = Harness::new();
        let id = h.create("Phone");
        let mut opts = h.options(RUN_FOREVER);
        opts.emulator_bin = Some(aemu_testkit::scripts::discovery_emulator_with(
            &h.bin(),
            &h.run,
            &format!(
                "if [ \"$GRPC\" = \"{busy_grpc}\" ]; then echo 'grpc port in use' >&2; exit 1; fi"
            ),
            RUN_FOREVER,
        ));
        let calls = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let seen = calls.clone();
        opts.pick_ports = Some(Box::new(move |in_use: &[u16]| {
            seen.lock().unwrap().push(in_use.to_vec());
            if in_use.contains(&first_console) {
                Some((second_console, second_grpc))
            } else {
                Some((first_console, busy_grpc))
            }
        }));
        h.start(opts);
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        assert_eq!(h.console_ports(), vec![second_console]);
        assert_eq!(calls.lock().unwrap().len(), 2);
        assert!(
            !h.seen.iter().any(|e| matches!(e, Event::Error(_))),
            "{:#?}",
            h.seen
        );
        h.quit(true);
        drop(taken);
    }

    /// A running spawned device with a fake console and gRPC server; the
    /// screen is being recorded.
    fn recording_device(
        fail_stop: bool,
    ) -> (
        Harness,
        String,
        aemu_testkit::fake_console::FakeConsole,
        tokio::runtime::Runtime,
    ) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (grpc, _fake, _task) = rt.block_on(aemu_testkit::fake_grpc::start("tok"));
        let (console, fake_console, _ctask) =
            rt.block_on(aemu_testkit::fake_console::start("ctok"));
        fake_console
            .fail_stop
            .store(fail_stop, std::sync::atomic::Ordering::SeqCst);
        let mut h = Harness::new();
        h.write_console_token("ctok");
        let id = h.create("Phone");
        h.start(h.options_with_ports(console, grpc));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        h.send(Command::StartRecording(id.clone()));
        h.wait_for(
            "the recording",
            |e| matches!(e, Event::Devices(l) if l.iter().any(|d| d.id == id && d.recording)),
        );
        (h, id, fake_console, rt)
    }

    #[test]
    fn stopping_a_recording_device_saves_the_recording() {
        let (mut h, id, console, _rt) = recording_device(false);
        h.send(Command::StopDevice(id.clone()));
        let saved = h.wait_for("the saved recording", |e| matches!(e, Event::Saved { .. }));
        let Event::Saved { what, path } = saved else {
            unreachable!()
        };
        assert_eq!(what, "Recording");
        assert_eq!(path.parent().unwrap(), h.pictures().join("AndroidEmulator"));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            aemu_testkit::fake_console::FAKE_WEBM
        );
        h.wait_state(&id, |s| *s == RunState::Stopped);
        assert!(
            console
                .commands()
                .contains(&"screenrecord stop".to_string())
        );
        h.quit(true);
    }

    #[test]
    fn a_recording_that_cant_be_saved_on_stop_is_reported() {
        let (mut h, id, _console, _rt) = recording_device(true);
        h.send(Command::StopDevice(id.clone()));
        let e = h.wait_error("recording");
        assert!(e.title.contains("couldn't be saved"), "{e:?}");
        h.wait_state(&id, |s| *s == RunState::Stopped);
        h.quit(true);
    }

    #[test]
    fn a_concurrent_stop_and_stop_recording_save_once_without_error() {
        let (mut h, id, console, _rt) = recording_device(false);
        // The device's stop reaches the console while the first is unanswered.
        console
            .stop_delay_ms
            .store(300, std::sync::atomic::Ordering::SeqCst);
        h.send(Command::StopRecording(id.clone()));
        let deadline = Instant::now() + WAIT;
        while console.stops_received() == 0 {
            assert!(
                Instant::now() < deadline,
                "the stop never reached the console"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        h.send(Command::StopDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopped);
        // The save may land before or after the device is Stopped.
        let is_saved = |e: &Event| matches!(e, Event::Saved { what, .. } if what == "Recording");
        if !h.seen.iter().any(is_saved) {
            h.wait_for("the saved recording", is_saved);
        }
        h.quit(true);
        let saved = h
            .seen
            .iter()
            .filter(|e| matches!(e, Event::Saved { what, .. } if what == "Recording"))
            .count();
        assert_eq!(saved, 1, "{:#?}", h.seen);
        assert!(
            !h.seen.iter().any(|e| matches!(e, Event::Error(u)
                if u.title.contains("couldn't be saved") || u.title.contains("Not recording"))),
            "{:#?}",
            h.seen
        );
    }

    #[test]
    fn console_token_is_not_sent_when_the_emulator_is_gone() {
        let (mut h, id, console, _rt) = recording_device(false);
        h.send(Command::StopRecording(id.clone()));
        h.wait_for("the saved recording", |e| matches!(e, Event::Saved { .. }));
        for e in std::fs::read_dir(&h.run).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if name.starts_with("pid_") && name.ends_with(".ini") {
                std::fs::remove_file(p).unwrap();
            }
        }
        let before = console.auth_attempts();
        h.send(Command::StartRecording(id.clone()));
        let e = h.wait_error("console");
        assert_eq!(e.title, "Can't reach the emulator console");
        assert_eq!(console.auth_attempts(), before);
        h.quit(false);
    }

    #[test]
    fn quit_also_stops_devices_found_running() {
        use aemu_testkit::fake_grpc::start;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (port, fake, _task) = rt.block_on(start("tok-quit"));
        let mut h = Harness::new();
        let id = h.create("Phone");
        let mut child = sleeper();
        h.plant_discovery(
            child.id(),
            &id,
            &format!("grpc.port={port}\ngrpc.token=tok-quit\n"),
        );
        let mut opts = h.options(RUN_FOREVER);
        opts.skip_grpc = false;
        h.start(opts);
        h.wait_state(&id, |s| *s == RunState::Running);
        h.quit(true);
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            fake.calls().contains(&"set_vm_state 5".to_string()),
            "{:?}",
            fake.calls()
        );
    }

    /// A fake adb that answers `dumpsys power` with `answers` in turn (the
    /// last one repeats), or fails when `answers` is empty.
    fn adb_with_screen(h: &Harness, answers: &[&str]) {
        let counter = h.tmp.path().join("power-count");
        let mut body = String::from("case \"$*\" in\n*\"'dumpsys' 'power'\"*)\n");
        if answers.is_empty() {
            body.push_str("echo 'boom' >&2; exit 1;;\n");
        } else {
            body.push_str(&format!(
                "n=$(cat '{c}' 2>/dev/null || echo 0); n=$((n + 1)); echo $n > '{c}'\ncase $n in\n",
                c = counter.display()
            ));
            for (i, a) in answers.iter().enumerate() {
                let pat = if i + 1 == answers.len() {
                    "*".to_string()
                } else {
                    (i + 1).to_string()
                };
                body.push_str(&format!("{pat}) echo '  mWakefulness={a}';;\n"));
            }
            body.push_str("esac;;\n");
        }
        body.push_str("esac\nexit 0");
        fake_adb(&h.bin(), &body);
    }

    /// Every `ScreenOn` seen so far, as `(id, on)`.
    fn screen_events(h: &Harness) -> Vec<(String, bool)> {
        h.seen
            .iter()
            .filter_map(|e| match e {
                Event::ScreenOn { id, on } => Some((id.clone(), *on)),
                _ => None,
            })
            .collect()
    }

    /// Reads events for `span` (they all land in `seen`).
    fn drain_for(h: &mut Harness, span: Duration) {
        let end = Instant::now() + span;
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            if let Ok(e) = h.handle().events.recv_timeout(left) {
                h.seen.push(e);
            }
        }
    }

    #[test]
    fn screen_state_changes_are_reported_once() {
        let mut h = Harness::new();
        adb_with_screen(&h, &["Awake", "Awake", "Asleep"]);
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_for("screen off", |e| {
            matches!(e, Event::ScreenOn { on: false, .. })
        });
        // Many more polls answer Asleep; none of them is reported again.
        drain_for(&mut h, Duration::from_millis(600));
        assert_eq!(
            screen_events(&h),
            vec![(id.clone(), true), (id.clone(), false)]
        );
        // The device list carries the state too.
        assert!(
            h.seen.iter().any(|e| matches!(
                e,
                Event::Devices(l) if l.iter().any(|d| d.screen_on == Some(false))
            )),
            "{:#?}",
            h.seen
        );
        h.quit(true);
    }

    #[test]
    fn screen_poll_failures_are_quiet() {
        let mut h = Harness::new();
        adb_with_screen(&h, &[]);
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        drain_for(&mut h, Duration::from_secs(2));
        assert!(
            !h.seen.iter().any(|e| matches!(e, Event::Error(_))),
            "{:#?}",
            h.seen
        );
        assert!(screen_events(&h).is_empty());
        h.quit(true);
    }

    #[test]
    fn attached_device_gets_screen_state_without_other_commands() {
        let mut h = Harness::new();
        adb_with_screen(&h, &["Asleep"]);
        let id = h.create("Phone");
        let mut child = sleeper();
        h.plant_discovery(child.id(), &id, "");
        h.start(h.options(RUN_FOREVER));
        h.wait_state(&id, |s| *s == RunState::Running);
        // Nothing but the poll starts the private adb server.
        h.wait_for("screen off", |e| {
            matches!(e, Event::ScreenOn { on: false, .. })
        });
        h.quit(true);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_failing_adb_start_stays_quiet_for_attached_devices() {
        let mut h = Harness::new();
        fake_adb(&h.bin(), "exit 1");
        let id = h.create("Phone");
        let mut child = sleeper();
        h.plant_discovery(child.id(), &id, "");
        h.start(h.options(RUN_FOREVER));
        h.wait_state(&id, |s| *s == RunState::Running);
        drain_for(&mut h, Duration::from_millis(800));
        assert!(
            !h.seen.iter().any(|e| matches!(e, Event::Error(_))),
            "{:#?}",
            h.seen
        );
        h.quit(true);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_power_key_makes_the_screen_state_catch_up_quickly() {
        use aemu_testkit::fake_grpc::start;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (grpc, _fake, _task) = rt.block_on(start("tok"));
        let mut h = Harness::new();
        adb_with_screen(&h, &["Awake", "Asleep"]);
        let id = h.create("Phone");
        let mut opts = h.options_with_ports(free_port(), grpc);
        // Far longer than the test waits: only the nudge can make it in time.
        opts.screen_poll_interval = Duration::from_secs(8);
        h.start(opts);
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_for("screen on", |e| {
            matches!(e, Event::ScreenOn { on: true, .. })
        });
        let started = Instant::now();
        h.send(Command::Key {
            id: id.clone(),
            key: KeyPress::Power,
        });
        h.wait_for("screen off", |e| {
            matches!(e, Event::ScreenOn { on: false, .. })
        });
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{:?}",
            started.elapsed()
        );
        h.quit(true);
    }

    #[test]
    fn a_stopped_device_is_not_polled_any_more() {
        let mut h = Harness::new();
        adb_with_screen(&h, &["Awake"]);
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
        });
        h.wait_for("screen on", |e| {
            matches!(e, Event::ScreenOn { on: true, .. })
        });
        h.send(Command::StopDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopped);
        adb_with_screen(&h, &["Asleep"]);
        drain_for(&mut h, Duration::from_millis(500));
        assert_eq!(screen_events(&h), vec![(id.clone(), true)]);
        h.quit(true);
    }

    #[test]
    fn clone_with_a_bad_name_reaches_the_ui_as_an_error() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::CloneDevice {
            id,
            new_name: "bad\nname".into(),
        });
        h.wait_for("an error", |e| matches!(e, Event::Error(_)));
        h.quit(true);
    }
}
