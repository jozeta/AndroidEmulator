//! Core orchestration against a fake emulator, a fake adb and (for gRPC) an
//! in-process fake emulator server. No network, no real SDK, nothing under
//! `~/.android` or `~/Library/Android`.

use aemu_core::Settings;
use aemu_core::*;

mod common;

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
    assert_eq!(s.adb_port, 0, "automatic");
    assert_eq!(s.channel, Channel::Stable);
    assert!(s.stop_devices_on_quit);
    assert_eq!(s, Settings::default());
    assert!(warning.is_none());

    // Round trip.
    let changed = Settings {
        adb_port: 6000,
        channel: Channel::Beta,
        stop_devices_on_quit: false,
        panel_width: 700,
        ..Settings::default()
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
        assert_eq!(s.adb_port, 0, "{bad}");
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
    use crate::common::*;
    use aemu_emulator::pid_alive;
    use aemu_testkit::scripts::{argv_words as argv, fake_adb};
    use std::time::{Duration, Instant};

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

    fn workspaces(h: &mut Harness, what: &str, n: usize) -> Vec<WorkspaceSummary> {
        match h.wait_for(what, |e| matches!(e, Event::Workspaces(l) if l.len() == n)) {
            Event::Workspaces(list) => list,
            _ => unreachable!(),
        }
    }

    #[test]
    fn workspace_commands_answer_with_events() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        workspaces(&mut h, "the list at start", 0);
        h.send(Command::Workspace(WorkspaceCommand::Create {
            name: "Bank app".into(),
            device: Some(id.clone()),
            snapshot: Some("clean_start".into()),
            open: false,
        }));
        let list = workspaces(&mut h, "the list after create", 1);
        let ws = &list[0];
        assert_eq!(ws.name, "Bank app");
        assert_eq!(
            ws.device.as_ref().map(|d| d.avd_id.as_str()),
            Some(id.as_str())
        );
        assert!(ws.device_present && !ws.damaged && !ws.imported);
        assert_eq!(ws.open_on, None);
        assert!(ws.bytes > 0);
        h.send(Command::Workspace(WorkspaceCommand::SetNotes {
            id: ws.id.clone(),
            text: "Login uses 2FA".into(),
        }));
        let notes = h.wait_for("the notes", |e| matches!(e, Event::WorkspaceNotes { .. }));
        assert!(matches!(
            notes,
            Event::WorkspaceNotes { text, cut: false, .. } if text == "Login uses 2FA"
        ));
        h.send(Command::Workspace(WorkspaceCommand::Delete("../x".into())));
        h.wait_error("Couldn't delete the workspace");
        h.send(Command::Workspace(WorkspaceCommand::Delete(ws.id.clone())));
        workspaces(&mut h, "the list after delete", 0);
        h.quit(false);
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
            capture: false,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        let states: Vec<RunState> = h.seen.iter().filter_map(|e| state_in(e, &id)).collect();
        let pos = |s: RunState| states.iter().position(|x| *x == s).unwrap();
        assert!(pos(RunState::Starting) < pos(RunState::Booting));
        assert!(pos(RunState::Booting) < pos(RunState::Running));
        // last_used was recorded on start.
        let avd = aemu_avd::list_avds(&h.paths.avd_home).remove(0);
        assert!(avd.meta.last_used.is_some());
        // The private adb server was started lazily on the port the core
        // chose (the preferred one may have been taken meanwhile).
        let adb = argv(&h.adb_log);
        let port = adb
            .windows(3)
            .find(|w| w[0] == "-P" && w[2] == "start-server")
            .map(|w| w[1].clone())
            .unwrap_or_else(|| panic!("no start-server in {adb:?}"));
        assert!(port.parse::<u16>().is_ok_and(|p| p > 0), "{port}");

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
            capture: false,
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
            capture: false,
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
                capture: false,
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
            capture: false,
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
            capture: false,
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
                                checksum: aemu_sdk::Checksum::Sha1("a".repeat(40)),
                                format: aemu_sdk::ArchiveFormat::Zip,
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
        assert!(calls.contains(&"set_physical_model target=1 [0.0, 0.0, 90.0]".to_string()));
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
            capture: false,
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

    /// The ports the fake adb was told to use (`-P <port>`).
    fn adb_ports(h: &Harness) -> Vec<u16> {
        let a = argv(&h.adb_log);
        a.windows(2)
            .filter(|w| w[0] == "-P")
            .filter_map(|w| w[1].parse().ok())
            .collect()
    }

    #[test]
    fn a_port_that_already_answers_is_never_used() {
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
            capture: false,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        h.quit(true);
        let ports = adb_ports(&h);
        assert!(!ports.is_empty(), "{:?}", argv(&h.adb_log));
        assert!(ports.iter().all(|p| *p != port), "{ports:?} vs {port}");
        assert!(argv(&h.adb_log).contains(&"start-server".to_string()));
    }

    #[test]
    fn by_default_a_free_port_is_picked_and_shown_to_the_tools() {
        let mut h = Harness::new();
        std::fs::write(&h.paths.settings_file, "adb_port = 0\n").unwrap();
        h.start(h.options(RUN_FOREVER));
        h.send(Command::CopyToolsEnv);
        let e = h.wait_for("clipboard", |e| matches!(e, Event::Clipboard(_)));
        let Event::Clipboard(line) = e else {
            unreachable!()
        };
        let ports = adb_ports(&h);
        let port = *ports.first().expect("adb was started");
        assert!(port >= 1024 && port != 5037 && port != 5137, "{port}");
        assert!(ports.iter().all(|p| *p == port), "{ports:?}");
        assert_eq!(line, format!("ADB_SERVER_SOCKET=tcp:127.0.0.1:{port}"));
        h.quit(true);
    }

    #[test]
    fn cloned_device_copies_its_file() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        let store = UiStateStore::new(&h.paths.root);
        let mut ui = DeviceUiState::default();
        ui.traffic.query = Some("host:a.test".into());
        ui.window.tab = Some("Traffic".into());
        store.save(&id, &ui).unwrap();
        h.start(h.options(RUN_FOREVER));
        h.send(Command::CloneDevice {
            id: id.clone(),
            new_name: "Copy".into(),
        });
        let e = h.wait_for(
            "the clone",
            |e| matches!(e, Event::Devices(l) if l.len() == 2),
        );
        let Event::Devices(l) = e else { unreachable!() };
        let copy = l.iter().find(|d| d.id != id).unwrap().id.clone();
        assert_eq!(store.load(&copy), ui);
        assert_eq!(store.load(&id), ui);
        h.quit(true);
    }

    #[test]
    fn deleted_device_loses_its_file() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        let store = UiStateStore::new(&h.paths.root);
        let mut ui = DeviceUiState::default();
        ui.apps.include_system = Some(true);
        store.save(&id, &ui).unwrap();
        store.save("Other", &ui).unwrap();
        let file = store.path_for(&id).unwrap();
        assert!(file.exists());
        h.start(h.options(RUN_FOREVER));
        h.send(Command::DeleteDevice(id.clone()));
        h.wait_for(
            "the delete",
            |e| matches!(e, Event::Devices(l) if l.is_empty()),
        );
        assert!(!file.exists());
        // Another device's file stays.
        assert_eq!(store.load("Other"), ui);
        // A new device with the same id starts with the defaults.
        assert_eq!(store.load(&id), DeviceUiState::default());
        h.quit(true);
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
    fn the_panel_width_is_saved_quietly_and_kept_by_a_settings_save() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let file = h.paths.settings_file.clone();
        h.send(Command::SetPanelWidth(612));
        let saved = || Settings::load(&file).0.panel_width;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while saved() != 612 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(saved(), 612);
        // Out-of-range widths are clamped.
        h.send(Command::SetPanelWidth(5000));
        while saved() != 1000 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(saved(), 1000);
        // A save from the settings dialog (which doesn't know the width)
        // leaves it alone.
        h.send(Command::UpdateSettings(Settings {
            channel: Channel::Beta,
            ..base_settings(&h)
        }));
        h.wait_for(
            "settings",
            |e| matches!(e, Event::Settings { settings, .. } if settings.channel == Channel::Beta),
        );
        assert_eq!(saved(), 1000);
        h.quit(true);
    }

    #[test]
    fn traffic_prefs_are_saved_quietly_echoed_and_kept_by_a_settings_save() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let file = h.paths.settings_file.clone();
        let prefs = TrafficPrefs {
            columns: Some(vec!["path".into(), "status".into()]),
            filters_open: true,
        };
        h.send(Command::SetTrafficPrefs(prefs.clone()));
        h.wait_for(
            "traffic prefs",
            |e| matches!(e, Event::TrafficPrefs(p) if *p == prefs),
        );
        assert_eq!(Settings::load(&file).0.traffic, prefs);
        // A save from the settings dialog (which doesn't know them) leaves
        // them alone.
        h.send(Command::UpdateSettings(Settings {
            channel: Channel::Beta,
            ..base_settings(&h)
        }));
        h.wait_for(
            "settings",
            |e| matches!(e, Event::Settings { settings, .. } if settings.channel == Channel::Beta),
        );
        assert_eq!(Settings::load(&file).0.traffic, prefs);
        // Columns that can't be stored are refused, not saved.
        h.send(Command::SetTrafficPrefs(TrafficPrefs {
            columns: Some(vec![]),
            ..prefs.clone()
        }));
        h.send(Command::SetTrafficPrefs(TrafficPrefs {
            filters_open: false,
            ..prefs.clone()
        }));
        h.wait_for(
            "traffic prefs",
            |e| matches!(e, Event::TrafficPrefs(p) if !p.filters_open),
        );
        assert_eq!(Settings::load(&file).0.traffic.columns, prefs.columns);
        h.quit(true);
    }

    #[test]
    fn overlapping_filter_saves_all_land_without_errors() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let file = h.paths.settings_file.clone();
        for i in 0..12 {
            h.send(Command::SaveFilter(SavedFilter {
                name: format!("F{i}"),
                query: format!("level:error tag:t{i}"),
            }));
        }
        let mut last = 0;
        while last < 12 {
            let e = h.wait_for("filters", |e| matches!(e, Event::SavedFilters(_)));
            let Event::SavedFilters(list) = e else {
                unreachable!()
            };
            last = list.len();
        }
        assert!(
            !h.seen.iter().any(|e| matches!(e, Event::Error(_))),
            "no error notice: {:#?}",
            h.seen
        );
        assert_eq!(Settings::load(&file).0.saved_filters.len(), 12);
        h.quit(true);
    }

    #[test]
    fn saved_filters_are_saved_deleted_and_kept_by_a_settings_save() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        let file = h.paths.settings_file.clone();
        h.send(Command::SaveFilter(SavedFilter {
            name: "Errors".into(),
            query: "level:error".into(),
        }));
        let e = h.wait_for("filters", |e| matches!(e, Event::SavedFilters(_)));
        let Event::SavedFilters(list) = e else {
            unreachable!()
        };
        assert_eq!(list.len(), 1);
        assert_eq!(Settings::load(&file).0.saved_filters, list);
        // A duplicate name is refused with an error and changes nothing.
        h.send(Command::SaveFilter(SavedFilter {
            name: "ERRORS".into(),
            query: "x".into(),
        }));
        h.wait_for("refusal", |e| matches!(e, Event::Error(_)));
        // A save from the settings dialog (built from defaults) keeps them.
        h.send(Command::UpdateSettings(Settings {
            channel: Channel::Beta,
            ..base_settings(&h)
        }));
        h.wait_for(
            "settings",
            |e| matches!(e, Event::Settings { settings, .. } if settings.channel == Channel::Beta && settings.saved_filters.len() == 1),
        );
        assert_eq!(Settings::load(&file).0.saved_filters.len(), 1);
        h.send(Command::DeleteFilter("errors".into()));
        let e = h.wait_for("filters", |e| matches!(e, Event::SavedFilters(_)));
        let Event::SavedFilters(list) = e else {
            unreachable!()
        };
        assert!(list.is_empty());
        assert!(Settings::load(&file).0.saved_filters.is_empty());
        h.quit(true);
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
                                checksum: aemu_sdk::Checksum::Sha1("a".repeat(40)),
                                format: aemu_sdk::ArchiveFormat::Zip,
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
            capture: false,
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
            capture: false,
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
            capture: false,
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
                capture: false,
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
            capture: false,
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
            capture: false,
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
        let mut body = String::from("case \"$_match\" in\n*\"'dumpsys' 'power'\"*)\n");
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
            capture: false,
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
            capture: false,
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
    fn a_device_is_not_launched_when_the_private_adb_server_did_not_start() {
        let mut h = Harness::new();
        fake_adb(&h.bin(), "echo 'adb: boom' >&2\nexit 1");
        let id = h.create("Phone");
        let seen_port = h.tmp.path().join("adb-port-seen");
        h.start(h.options(&format!(
            "echo \"$ANDROID_ADB_SERVER_PORT\" > '{}'\nsleep 600 &\nwait",
            seen_port.display()
        )));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        let failed = h.wait_state(&id, |s| matches!(s, RunState::Failed(_)));
        assert_eq!(
            failed,
            RunState::Failed("The private adb server didn't start".into())
        );
        let e = h
            .seen
            .iter()
            .find_map(|e| match e {
                Event::Error(u) if u.title == "Couldn't start Phone" => Some(u.clone()),
                _ => None,
            })
            .expect("an error naming the device");
        assert!(e.next_step.contains("private adb server"), "{e:?}");
        assert!(e.details.contains("adb: boom"), "{e:?}");
        assert!(!seen_port.exists(), "the emulator must not be launched");
        assert!(h.console_ports().is_empty());
        h.quit(true);
    }

    #[test]
    fn a_launch_gets_the_port_of_the_server_that_started() {
        let mut h = Harness::new();
        let seen_port = h.tmp.path().join("adb-port-seen");
        let id = h.create("Phone");
        h.start(h.options(&format!(
            "echo \"$ANDROID_ADB_SERVER_PORT\" > '{}'\nsleep 600 &\nwait",
            seen_port.display()
        )));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        let port: u16 = std::fs::read_to_string(&seen_port)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_ne!(port, 0);
        let log = aemu_testkit::scripts::argv_words(&h.adb_log);
        assert!(
            log.windows(2).any(|w| w == ["-P", &port.to_string()]),
            "{log:?}"
        );
        h.quit(true);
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
            capture: false,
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
            capture: false,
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

    fn start_capture(h: &mut Harness, id: &str) {
        h.send(Command::StartDevice {
            id: id.to_string(),
            cold_boot: false,
            snapshot: None,
            capture: true,
        });
        h.wait_state(id, |s| *s == RunState::Running);
    }

    /// The `-tcpdump` value of one launch, if any.
    fn tcpdump_arg(launch: &[String]) -> Option<std::path::PathBuf> {
        launch
            .windows(2)
            .find(|w| w[0] == "-tcpdump")
            .map(|w| std::path::PathBuf::from(&w[1]))
    }

    /// The capture files the core lists for `id`.
    fn listed(h: &mut Harness, id: &str) -> Vec<CaptureFile> {
        h.send(Command::Capture(CaptureCommand::List(id.to_string())));
        let want = id.to_string();
        match h.wait_for(
            "the capture list",
            |e| matches!(e, Event::Captures { device, .. } if *device == want),
        ) {
            Event::Captures { files, .. } => files,
            _ => unreachable!(),
        }
    }

    fn capture_failed(h: &mut Harness, p: &std::path::Path) -> UserError {
        let want = p.to_path_buf();
        match h.wait_for(
            "a refused capture path",
            |e| matches!(e, Event::CaptureFailed { path, .. } if *path == want),
        ) {
            Event::CaptureFailed { error, .. } => error,
            _ => unreachable!(),
        }
    }

    #[test]
    fn capture_start_adds_tcpdump_arg() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options_logging_argv());
        start_capture(&mut h, &id);
        let launches = h.emulator_launches();
        assert_eq!(launches.len(), 1, "{launches:?}");
        let file = tcpdump_arg(&launches[0]).expect("a -tcpdump argument");
        assert_eq!(file.parent(), Some(h.paths.captures.as_path()));
        let name = file.file_name().unwrap().to_str().unwrap().to_string();
        let stamp = name
            .strip_prefix(&format!("{id}-"))
            .and_then(|r| r.strip_suffix(".pcap"))
            .unwrap_or_else(|| panic!("{name}"));
        // yyyymmdd-hhmmss
        assert_eq!(stamp.len(), 15, "{stamp}");
        assert!(
            stamp.chars().enumerate().all(|(i, c)| if i == 8 {
                c == '-'
            } else {
                c.is_ascii_digit()
            }),
            "{stamp}"
        );
        // Listed as running; deleting it is refused while it runs.
        let files = listed(&mut h, &id);
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(files[0].running);
        h.send(Command::Capture(CaptureCommand::Delete(file.clone())));
        let e = capture_failed(&mut h, &file);
        assert!(e.title.contains("in use"), "{e:?}");
        assert!(file.exists());
        // The core refuses to summarise it too (not only the UI).
        h.send(Command::Capture(CaptureCommand::Summarize(file.clone())));
        let e = capture_failed(&mut h, &file);
        assert!(e.title.contains("in use"), "{e:?}");
        assert!(
            !h.seen
                .iter()
                .any(|e| matches!(e, Event::CaptureSummary { .. }))
        );
        h.quit(true);
    }

    #[test]
    fn stopping_a_device_lists_its_capture_as_done() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options_logging_argv());
        start_capture(&mut h, &id);
        h.send(Command::StopDevice(id.clone()));
        // A fresh list comes by itself once the run has ended (it may come
        // before or after the device list saying Stopped).
        let want = id.clone();
        let done = move |e: &Event| {
            matches!(e, Event::Captures { device, files } if *device == want
                && files.iter().all(|f| !f.running && !f.maybe_running))
        };
        let e = match h.seen.iter().find(|e| done(e)) {
            Some(e) => e.clone(),
            None => h.wait_for("the list after the stop", &done),
        };
        let Event::Captures { files, .. } = e else {
            unreachable!()
        };
        h.wait_state(&id, |s| *s == RunState::Stopped);
        assert_eq!(files.len(), 1, "{files:?}");
        h.quit(true);
    }

    #[test]
    fn newest_capture_of_an_attached_device_may_still_be_recording() {
        let names = ["20261214-100000", "20261215-100000"];
        let a = Attached::prepared(&[], 0.0, |h, id| {
            for (i, stamp) in names.iter().enumerate() {
                let p = h.paths.captures.join(format!("{id}-{stamp}.pcap"));
                std::fs::write(&p, b"").unwrap();
                let t = std::time::SystemTime::UNIX_EPOCH
                    + Duration::from_secs(1_000_000 + i as u64 * 100);
                std::fs::File::options()
                    .write(true)
                    .open(&p)
                    .unwrap()
                    .set_modified(t)
                    .unwrap();
            }
        });
        let mut h_owned = a;
        let id = h_owned.id.clone();
        let h = &mut h_owned.h;
        let newest = h.paths.captures.join(format!("{id}-{}.pcap", names[1]));
        let older = h.paths.captures.join(format!("{id}-{}.pcap", names[0]));
        let files = listed(h, &id);
        assert_eq!(files.len(), 2, "{files:?}");
        assert_eq!(files[0].path.file_name(), newest.file_name());
        assert!(files[0].maybe_running && !files[0].running, "{files:?}");
        assert!(!files[1].maybe_running && !files[1].running, "{files:?}");
        for cmd in [
            CaptureCommand::Summarize(newest.clone()),
            CaptureCommand::Delete(newest.clone()),
        ] {
            h.send(Command::Capture(cmd));
            let e = capture_failed(h, &newest);
            assert!(e.title.contains("may still be recording"), "{e:?}");
        }
        assert!(newest.exists());
        // The older one is free.
        h.send(Command::Capture(CaptureCommand::Delete(older.clone())));
        let want = id.clone();
        h.wait_for("the list after the delete", |e| {
            matches!(e, Event::Captures { device, files } if *device == want && files.len() == 1)
        });
        assert!(!older.exists());
        h_owned.end();
    }

    #[test]
    fn capture_file_is_precreated_private() {
        use std::os::unix::fs::PermissionsExt;
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options_logging_argv());
        start_capture(&mut h, &id);
        let file = tcpdump_arg(&h.emulator_launches()[0]).unwrap();
        let meta = std::fs::symlink_metadata(&file).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let dir = std::fs::metadata(&h.paths.captures).unwrap();
        assert_eq!(dir.permissions().mode() & 0o777, 0o700);
        // The pure name helper agrees on the folder and the device prefix.
        let named = capture_path(&h.paths, &id, time::OffsetDateTime::UNIX_EPOCH);
        assert_eq!(
            named,
            h.paths.captures.join(format!("{id}-19700101-000000.pcap"))
        );
        h.quit(true);
    }

    #[test]
    fn restart_starts_without_capture() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options_logging_argv());
        start_capture(&mut h, &id);
        h.send(Command::RestartDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopped);
        h.wait_state(&id, |s| *s == RunState::Running);
        let launches = h.emulator_launches();
        assert_eq!(launches.len(), 2, "{launches:?}");
        assert!(tcpdump_arg(&launches[0]).is_some());
        assert_eq!(tcpdump_arg(&launches[1]), None, "{:?}", launches[1]);
        // The earlier capture is kept, and no longer running.
        let files = listed(&mut h, &id);
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(!files[0].running);
        h.quit(true);
    }

    #[test]
    fn paths_outside_captures_are_refused() {
        let mut h = Harness::new();
        h.start(h.options(RUN_FOREVER));
        // A pcap header with no packets (little-endian, Ethernet).
        let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        pcap.extend_from_slice(&[0; 8]);
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());
        let outside = h.paths.root.join("outside.pcap");
        std::fs::write(&outside, &pcap).unwrap();
        let dotdot = h.paths.captures.join("..").join("outside.pcap");
        let link = h.paths.captures.join("dev-20260101-000000.pcap");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let text = h.paths.captures.join("dev-20260101-000001.txt");
        std::fs::write(&text, &pcap).unwrap();
        for p in [&dotdot, &link, &text, &outside] {
            for cmd in [
                CaptureCommand::Delete(p.clone()),
                CaptureCommand::Summarize(p.clone()),
                CaptureCommand::Reveal(p.clone()),
            ] {
                h.send(Command::Capture(cmd));
                let e = capture_failed(&mut h, p);
                assert!(!e.title.is_empty());
            }
        }
        assert!(outside.exists() && text.exists());
        assert!(std::fs::symlink_metadata(&link).is_ok());
        assert!(
            !h.seen
                .iter()
                .any(|e| matches!(e, Event::CaptureSummary { .. })),
            "nothing outside was summarised"
        );
        // A real capture inside is summarised and deleted.
        let inside = h.paths.captures.join("dev-20260101-000002.pcap");
        std::fs::write(&inside, &pcap).unwrap();
        h.send(Command::Capture(CaptureCommand::Summarize(inside.clone())));
        let want = inside.clone();
        match h.wait_for(
            "a summary",
            |e| matches!(e, Event::CaptureSummary { path, .. } if *path == want),
        ) {
            Event::CaptureSummary { summary, .. } => {
                assert_eq!(summary.packets, 0);
                assert!(summary.conversations.is_empty());
            }
            _ => unreachable!(),
        }
        h.send(Command::Capture(CaptureCommand::Delete(inside.clone())));
        // The device's list comes again after a delete.
        let files = match h.wait_for(
            "the list after a delete",
            |e| matches!(e, Event::Captures { device, .. } if device == "dev"),
        ) {
            Event::Captures { files, .. } => files,
            _ => unreachable!(),
        };
        assert!(!inside.exists());
        assert!(files.is_empty(), "{files:?}");
        h.quit(true);
    }

    /// A running spawned device that talks to a fake console and gRPC
    /// server (no screen recording, no boot capture).
    fn console_device() -> (
        Harness,
        String,
        aemu_testkit::fake_console::FakeConsole,
        tokio::runtime::Runtime,
    ) {
        console_device_kind(DeviceKind::Research)
    }

    /// Like [`console_device`] for a device of `kind`.
    fn console_device_kind(
        kind: DeviceKind,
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
        let mut h = Harness::new();
        h.write_console_token("ctok");
        let id = h.create_kind("Phone", kind);
        h.start(h.options_with_ports(console, grpc));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        (h, id, fake_console, rt)
    }

    /// Waits for the recorder state of `id` that `pred` accepts.
    fn wait_recorder(
        h: &mut Harness,
        id: &str,
        what: &str,
        pred: impl Fn(&Option<PcapRecording>) -> bool,
    ) -> Option<PcapRecording> {
        let want = id.to_string();
        match h.wait_for(what, |e| {
            matches!(e, Event::CaptureRecorder { device, recording }
                if *device == want && pred(recording))
        }) {
            Event::CaptureRecorder { recording, .. } => recording,
            _ => unreachable!(),
        }
    }

    /// The path of the `network capture start` the console received.
    fn console_capture_path(
        console: &aemu_testkit::fake_console::FakeConsole,
    ) -> std::path::PathBuf {
        let line = console
            .commands()
            .into_iter()
            .find(|c| c.starts_with("network capture start "))
            .expect("a network capture start");
        std::path::PathBuf::from(line.trim_start_matches("network capture start "))
    }

    fn mode(p: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn fake_pcap() -> Vec<u8> {
        let mut want = aemu_testkit::fake_console::FAKE_PCAP_HEADER.to_vec();
        want.extend_from_slice(&aemu_testkit::fake_console::FAKE_PCAP_RECORD);
        want
    }

    #[test]
    fn recording_a_pcap_on_a_running_device() {
        let (mut h, id, console, _rt) = console_device();
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        let rec = wait_recorder(&mut h, &id, "the recording", Option::is_some).unwrap();
        assert!(rec.started > 0, "{rec:?}");
        // The console got a private, space-free staging file outside the
        // captures folder (the data folder may have a space in it).
        let staging = console_capture_path(&console);
        let text = staging.to_str().unwrap();
        assert!(!text.contains(char::is_whitespace), "{text}");
        assert!(!staging.starts_with(&h.paths.root), "{text}");
        assert_eq!(mode(staging.parent().unwrap()), 0o700);
        assert_eq!(mode(&staging), 0o600);
        // A second Record is refused while one runs.
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        let e = h.wait_error("recording");
        assert!(e.title.contains("Already recording"), "{e:?}");
        assert_eq!(
            console
                .commands()
                .iter()
                .filter(|c| c.starts_with("network capture start"))
                .count(),
            1
        );
        // A list also reports the recording and the size so far.
        h.send(Command::Capture(CaptureCommand::List(id.clone())));
        let rec = wait_recorder(&mut h, &id, "the size", |r| {
            r.as_ref().is_some_and(|r| r.size >= 24)
        });
        assert!(rec.is_some());
        // Stop: the file lands in the captures folder, owner-only, and is
        // listed as done.
        h.send(Command::Capture(CaptureCommand::StopRecording(id.clone())));
        wait_recorder(&mut h, &id, "the stop", Option::is_none);
        let want = id.clone();
        let e = h.wait_for("the list after the stop", |e| {
            matches!(e, Event::Captures { device, files } if *device == want && files.len() == 1)
        });
        let Event::Captures { files, .. } = e else {
            unreachable!()
        };
        let f = &files[0];
        assert!(!f.running && !f.maybe_running, "{f:?}");
        assert_eq!(f.path.parent(), Some(h.paths.captures.as_path()));
        let name = f.path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(&format!("{id}-")) && name.ends_with(".pcap"));
        assert_eq!(mode(&f.path), 0o600);
        assert_eq!(std::fs::read(&f.path).unwrap(), fake_pcap());
        assert!(!staging.exists() && !staging.parent().unwrap().exists());
        assert!(
            console
                .commands()
                .contains(&"network capture stop".to_string())
        );
        // The saved file can be summarised.
        h.send(Command::Capture(CaptureCommand::Summarize(f.path.clone())));
        let want = f.path.clone();
        h.wait_for(
            "a summary",
            |e| matches!(e, Event::CaptureSummary { path, .. } if *path == want),
        );
        h.quit(true);
    }

    #[test]
    fn stopping_a_device_saves_its_pcap_recording() {
        let (mut h, id, console, _rt) = console_device();
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        wait_recorder(&mut h, &id, "the recording", Option::is_some);
        h.send(Command::StopDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopped);
        let want = id.clone();
        let done = move |e: &Event| {
            matches!(e, Event::Captures { device, files } if *device == want
                && files.len() == 1 && files.iter().all(|f| !f.running))
        };
        let e = match h.seen.iter().find(|e| done(e)) {
            Some(e) => e.clone(),
            None => h.wait_for("the saved capture", &done),
        };
        let Event::Captures { files, .. } = e else {
            unreachable!()
        };
        assert_eq!(std::fs::read(&files[0].path).unwrap(), fake_pcap());
        assert!(
            console
                .commands()
                .contains(&"network capture stop".to_string())
        );
        h.quit(true);
    }

    #[test]
    fn a_pcap_recording_is_kept_when_the_emulator_dies() {
        let (mut h, id, _console, _rt) = console_device();
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        wait_recorder(&mut h, &id, "the recording", Option::is_some);
        let pid = h.emulator_pid(&id);
        // SAFETY: a plain signal to the fake emulator script this test runs.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        h.wait_state(&id, |s| matches!(s, RunState::Failed(_)));
        let want = id.clone();
        let saved = move |e: &Event| matches!(e, Event::Captures { device, files } if *device == want && files.len() == 1);
        let e = match h.seen.iter().find(|e| saved(e)) {
            Some(e) => e.clone(),
            None => h.wait_for("the kept capture", &saved),
        };
        let Event::Captures { files, .. } = e else {
            unreachable!()
        };
        // Only the header was written before the emulator died.
        assert_eq!(
            std::fs::read(&files[0].path).unwrap(),
            aemu_testkit::fake_console::FAKE_PCAP_HEADER
        );
        assert_eq!(mode(&files[0].path), 0o600);
        h.quit(true);
    }

    #[test]
    fn record_is_refused_on_a_stopped_device() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options(RUN_FOREVER));
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        let e = h.wait_error("running");
        assert!(!e.title.is_empty());
        wait_recorder(&mut h, &id, "the recorder state", Option::is_none);
        h.quit(true);
    }

    #[test]
    fn record_is_refused_while_a_boot_capture_runs() {
        let mut h = Harness::new();
        let id = h.create("Phone");
        h.start(h.options_logging_argv());
        start_capture(&mut h, &id);
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        let e = h.wait_error("capturing");
        assert!(e.title.contains("already capturing"), "{e:?}");
        wait_recorder(&mut h, &id, "the recorder state", Option::is_none);
        h.quit(true);
    }

    #[test]
    fn record_is_refused_while_an_attached_capture_may_run() {
        let a = Attached::prepared(&[], 0.0, |h, id| {
            let p = h.paths.captures.join(format!("{id}-20261215-100000.pcap"));
            std::fs::write(p, b"").unwrap();
        });
        let mut a = a;
        let id = a.id.clone();
        a.h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        let e = a.h.wait_error("capturing");
        assert!(e.title.contains("may already be capturing"), "{e:?}");
        a.end();
    }

    #[test]
    fn a_failed_record_start_leaves_nothing_behind() {
        let (mut h, id, console, _rt) = console_device();
        console
            .fail_capture_start
            .store(true, std::sync::atomic::Ordering::SeqCst);
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        let e = h.wait_error("recording packets");
        assert!(e.title.contains("Couldn't start"), "{e:?}");
        wait_recorder(&mut h, &id, "the recorder state", Option::is_none);
        let staging = console_capture_path(&console);
        assert!(!staging.parent().unwrap().exists());
        assert!(listed(&mut h, &id).is_empty());
        h.quit(true);
    }

    /// The device's AVD folder; a console that takes only bare file names
    /// writes under its `console_out/`.
    fn avd_dir(h: &Harness, id: &str) -> std::path::PathBuf {
        h.paths.avd_home.join(format!("{id}.avd"))
    }

    /// The arguments of the console's `<prefix>` lines, in order.
    fn console_args(
        console: &aemu_testkit::fake_console::FakeConsole,
        prefix: &str,
    ) -> Vec<String> {
        console
            .commands()
            .into_iter()
            .filter_map(|c| c.strip_prefix(prefix).map(str::to_string))
            .collect()
    }

    #[test]
    fn record_falls_back_to_a_bare_name_in_console_out() {
        let (mut h, id, console, _rt) = console_device();
        console.bare_names_in(avd_dir(&h, &id));
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        wait_recorder(&mut h, &id, "the recording", Option::is_some);
        // The path first; after the refusal a bare, random name.
        let starts = console_args(&console, "network capture start ");
        assert_eq!(starts.len(), 2, "{starts:?}");
        assert!(starts[0].starts_with('/'), "{starts:?}");
        let bare = starts[1].clone();
        assert!(
            bare.starts_with("aemu-") && bare.ends_with(".pcap") && !bare.contains('/'),
            "{bare}"
        );
        let out = avd_dir(&h, &id).join("console_out");
        assert_eq!(mode(&out), 0o700, "console_out is made private first");
        let written = out.join(&bare);
        assert!(written.exists());
        // Its size is reported from there.
        h.send(Command::Capture(CaptureCommand::List(id.clone())));
        wait_recorder(&mut h, &id, "the size", |r| {
            r.as_ref().is_some_and(|r| r.size >= 24)
        });
        h.send(Command::Capture(CaptureCommand::StopRecording(id.clone())));
        let want = id.clone();
        let e = h.wait_for("the list after the stop", |e| {
            matches!(e, Event::Captures { device, files } if *device == want && files.len() == 1)
        });
        let Event::Captures { files, .. } = e else {
            unreachable!()
        };
        let f = &files[0];
        let name = f.path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(&format!("{id}-")), "{name}");
        // The emulator made it with its own mode; the saved file is 0600.
        assert_eq!(mode(&f.path), 0o600);
        assert_eq!(std::fs::read(&f.path).unwrap(), fake_pcap());
        assert!(!written.exists(), "moved out of console_out");
        h.quit(true);
    }

    /// The recordings left in a device's `console_out/`.
    fn console_out_files(h: &Harness, id: &str) -> Vec<String> {
        std::fs::read_dir(avd_dir(h, id).join("console_out"))
            .map(|r| {
                r.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn wait_until(what: &str, cond: impl Fn() -> bool) {
        let end = std::time::Instant::now() + WAIT;
        while !cond() {
            assert!(
                std::time::Instant::now() < end,
                "timed out waiting for {what}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Stop while the bare-name start is still pending is refused (it
    /// would end nothing, and the start would then record untracked).
    #[test]
    fn stop_recording_while_the_start_is_pending_is_refused() {
        let (mut h, id, console, _rt) = console_device();
        console.bare_names_in(avd_dir(&h, &id));
        console
            .capture_start_delay_ms
            .store(400, std::sync::atomic::Ordering::SeqCst);
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        std::thread::sleep(std::time::Duration::from_millis(200));
        h.send(Command::Capture(CaptureCommand::StopRecording(id.clone())));
        let e = h.wait_error("Still starting");
        assert!(e.next_step.contains("moment"), "{e:?}");
        // Once started, Stop saves it and nothing is left behind.
        h.send(Command::Capture(CaptureCommand::List(id.clone())));
        wait_recorder(&mut h, &id, "the size", |r| {
            r.as_ref().is_some_and(|r| r.size >= 24)
        });
        h.send(Command::Capture(CaptureCommand::StopRecording(id.clone())));
        let want = id.clone();
        h.wait_for("the saved capture", |e| {
            matches!(e, Event::Captures { device, files } if *device == want && files.len() == 1)
        });
        assert!(
            console_out_files(&h, &id).is_empty(),
            "{:?}",
            console_out_files(&h, &id)
        );
        h.quit(true);
    }

    /// A device stop while the bare-name start is pending: when the start
    /// answers, what the emulator writes is saved, not left in console_out.
    #[test]
    fn a_device_stop_during_a_pending_start_still_saves_the_recording() {
        let (mut h, id, console, _rt) = console_device();
        console.bare_names_in(avd_dir(&h, &id));
        console
            .capture_start_delay_ms
            .store(400, std::sync::atomic::Ordering::SeqCst);
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        std::thread::sleep(std::time::Duration::from_millis(200));
        h.send(Command::StopDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopped);
        wait_until("console_out emptied", || {
            console_args(&console, "network capture start ").len() == 2
                && console_out_files(&h, &id).is_empty()
        });
        let files: Vec<_> = std::fs::read_dir(&h.paths.captures)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        assert_eq!(files.len(), 1, "one capture, not an empty extra: {files:?}");
        assert!(
            std::fs::read(&files[0])
                .unwrap()
                .starts_with(&aemu_testkit::fake_console::FAKE_PCAP_HEADER),
            "{files:?}"
        );
        h.quit(true);
    }

    /// The same with an emulator that takes the staging path: the staging
    /// folder stays ours until the start answers (never a path whose folder
    /// is gone, which another process could make again), and what the
    /// emulator wrote there is saved.
    #[test]
    fn a_device_stop_during_a_pending_staged_start_keeps_the_folder_and_saves() {
        let (mut h, id, console, _rt) = console_device();
        console
            .capture_start_delay_ms
            .store(400, std::sync::atomic::Ordering::SeqCst);
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        std::thread::sleep(std::time::Duration::from_millis(200));
        h.send(Command::StopDevice(id.clone()));
        h.wait_state(&id, |s| *s == RunState::Stopped);
        let captured = || {
            std::fs::read_dir(&h.paths.captures)
                .map(|r| r.filter_map(|e| e.ok()).map(|e| e.path()).collect())
                .unwrap_or_else(|_| Vec::<std::path::PathBuf>::new())
        };
        wait_until("the saved recording", || {
            captured().iter().any(|p| {
                std::fs::read(p)
                    .is_ok_and(|b| b.starts_with(&aemu_testkit::fake_console::FAKE_PCAP_HEADER))
            })
        });
        assert_eq!(captured().len(), 1, "{:?}", captured());
        let staging = console_capture_path(&console);
        wait_until("the staging folder removed after the save", || {
            !staging.parent().unwrap().exists()
        });
        h.quit(true);
    }

    /// Recordings a crash or a killed app left in console_out are removed
    /// when the device starts (nothing records then).
    #[test]
    fn leftover_recordings_in_console_out_are_removed_at_device_start() {
        let mut h = Harness::new();
        let id = h.create_kind("Phone", DeviceKind::Research);
        let out = avd_dir(&h, &id).join("console_out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("aemu-0123456789abcdef.pcap"), "p").unwrap();
        std::fs::write(out.join("aemu-fedcba9876543210.webm"), "w").unwrap();
        std::fs::write(out.join("theirs.txt"), "t").unwrap();
        h.start(h.options(RUN_FOREVER));
        h.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        h.wait_state(&id, |s| *s == RunState::Running);
        assert_eq!(console_out_files(&h, &id), ["theirs.txt"]);
        h.quit(true);
    }

    #[test]
    fn screen_recording_falls_back_to_a_bare_name_in_console_out() {
        let (mut h, id, console, _rt) = console_device();
        console.bare_names_in(avd_dir(&h, &id));
        h.send(Command::StartRecording(id.clone()));
        let want = id.clone();
        h.wait_for(
            "the recording",
            |e| matches!(e, Event::Devices(l) if l.iter().any(|d| d.id == want && d.recording)),
        );
        let starts = console_args(&console, "screenrecord start ");
        assert_eq!(starts.len(), 2, "{starts:?}");
        assert!(starts[0].starts_with('/'), "{starts:?}");
        let bare = starts[1].clone();
        assert!(
            bare.starts_with("aemu-") && bare.ends_with(".webm") && !bare.contains('/'),
            "{bare}"
        );
        let written = avd_dir(&h, &id).join("console_out").join(&bare);
        h.send(Command::StopRecording(id.clone()));
        let saved = h.wait_for(
            "the saved recording",
            |e| matches!(e, Event::Saved { what, .. } if what == "Recording"),
        );
        let Event::Saved { path, .. } = saved else {
            unreachable!()
        };
        assert_eq!(path.parent().unwrap(), h.pictures().join("AndroidEmulator"));
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(&format!("{id}-")), "{name}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            aemu_testkit::fake_console::FAKE_WEBM
        );
        assert!(!written.exists(), "moved out of console_out");
        h.quit(true);
    }

    /// Whether a launch keeps Wi-Fi on the network path captures see.
    fn capturable_wifi(launch: &[String]) -> bool {
        launch
            .windows(2)
            .any(|w| w[0] == "-feature" && w[1] == "-WiFiPacketStream")
    }

    #[test]
    fn wifi_stays_capturable_on_research_devices_and_starts_with_capture() {
        let mut h = Harness::new();
        let research = h.create_kind("Research", DeviceKind::Research);
        let play = h.create_kind("Play", DeviceKind::PlayStore);
        let play_capture = h.create_kind("PlayCap", DeviceKind::PlayStore);
        h.start(h.options_logging_argv());
        for id in [&research, &play] {
            h.send(Command::StartDevice {
                id: id.clone(),
                cold_boot: false,
                snapshot: None,
                capture: false,
            });
            h.wait_state(id, |s| *s == RunState::Running);
        }
        start_capture(&mut h, &play_capture);
        let launches = h.emulator_launches();
        let of = |id: &str| {
            launches
                .iter()
                .find(|l| l.windows(2).any(|w| w[0] == "-avd" && w[1] == id))
                .unwrap_or_else(|| panic!("{id} in {launches:?}"))
                .clone()
        };
        assert!(capturable_wifi(&of(&research)), "{:?}", of(&research));
        assert!(!capturable_wifi(&of(&play)), "{:?}", of(&play));
        assert!(
            capturable_wifi(&of(&play_capture)),
            "{:?}",
            of(&play_capture)
        );
        h.quit(true);
    }

    /// A Play Store device's Wi-Fi network differs between a normal start
    /// and a start with capture, so a capture start is a real boot that
    /// neither loads nor saves a snapshot; a Research device's network is
    /// the same either way, so its snapshots are used as usual.
    #[test]
    fn a_play_store_start_with_capture_neither_loads_nor_saves_a_snapshot() {
        let mut h = Harness::new();
        let play = h.create_kind("PlayCap", DeviceKind::PlayStore);
        let research = h.create_kind("ResCap", DeviceKind::Research);
        h.start(h.options_logging_argv());
        start_capture(&mut h, &play);
        start_capture(&mut h, &research);
        let launches = h.emulator_launches();
        let of = |id: &str| {
            launches
                .iter()
                .find(|l| l.windows(2).any(|w| w[0] == "-avd" && w[1] == id))
                .unwrap_or_else(|| panic!("{id} in {launches:?}"))
                .clone()
        };
        let has = |l: &[String], f: &str| l.iter().any(|a| a == f);
        let p = of(&play);
        assert!(
            has(&p, "-no-snapshot-load") && has(&p, "-no-snapshot-save"),
            "{p:?}"
        );
        let r = of(&research);
        assert!(
            !has(&r, "-no-snapshot-load") && !has(&r, "-no-snapshot-save"),
            "{r:?}"
        );
        h.quit(true);
    }

    #[test]
    fn record_is_refused_on_a_play_device_not_started_with_capture() {
        let (mut h, id, console, _rt) = console_device_kind(DeviceKind::PlayStore);
        h.send(Command::Capture(CaptureCommand::Record(id.clone())));
        let e = h.wait_error("Start the device with capture");
        assert!(e.title.contains("Wi-Fi"), "{e:?}");
        wait_recorder(&mut h, &id, "the recorder state", Option::is_none);
        assert!(console_args(&console, "network capture start ").is_empty());
        h.quit(true);
    }
}
