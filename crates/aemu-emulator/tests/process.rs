//! Process supervision against a fake emulator (a shell script on unix, a
//! `.cmd` file on Windows).

use aemu_emulator::LaunchOptions;

fn opts() -> LaunchOptions {
    LaunchOptions {
        avd_id: "Fake".into(),
        console_port: 5554,
        grpc_port: 8554,
        cold_boot: false,
        no_snapshot_save: false,
        snapshot: None,
        http_proxy: None,
        tcpdump: None,
        writable_system: false,
        wipe_data: false,
        legacy_wifi: false,
    }
}

#[cfg(unix)]
mod unix {
    use super::opts;
    use aemu_emulator::{EmuError, EmulatorProcess, emulator_env, pid_alive};
    use aemu_platform::AppPaths;
    use aemu_testkit::scripts::fake_emulator as script;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    struct Fixture {
        tmp: tempfile::TempDir,
        paths: AppPaths,
        run: PathBuf,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("root"));
        std::fs::create_dir_all(paths.avd_home.join("Fake.avd")).unwrap();
        let run = tmp.path().join("run");
        std::fs::create_dir_all(&run).unwrap();
        Fixture { tmp, paths, run }
    }

    impl Fixture {
        fn spawn(&self, body: &str) -> EmulatorProcess {
            let bin = script(self.tmp.path(), body);
            EmulatorProcess::spawn(
                &bin,
                &opts(),
                &emulator_env(&self.paths, 5137),
                &self.paths.avd_home,
                &self.paths.logs,
            )
            .unwrap()
        }

        /// A discovery file written by this test process (an alive pid that is
        /// not the launcher's).
        fn plant(&self, id: &str, dir: &Path, grpc: u16, console: u16) -> PathBuf {
            let f = self.run.join(format!("pid_{}.ini", std::process::id()));
            std::fs::write(
                &f,
                format!(
                    "avd.id={id}\navd.dir={}\ngrpc.port={grpc}\nport.serial={console}\n",
                    dir.display()
                ),
            )
            .unwrap();
            f
        }

        fn ours(&self) -> PathBuf {
            self.paths.avd_home.join("Fake.avd")
        }
    }

    async fn wait_dead(pid: u32) -> bool {
        for _ in 0..100 {
            if !pid_alive(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    async fn read_pid(file: &Path) -> u32 {
        for _ in 0..100 {
            if let Ok(t) = std::fs::read_to_string(file)
                && let Ok(p) = t.trim().parse()
            {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no pid in {}", file.display());
    }

    #[tokio::test]
    async fn early_exit_reports_stderr_tail() {
        let f = fixture();
        let mut p = f.spawn(
            "echo 'ERROR | x86_64 emulation currently requires hardware acceleration!' >&2\nexit 1",
        );
        let err = p
            .wait_ready(std::slice::from_ref(&f.run), Duration::from_secs(10))
            .await
            .unwrap_err();
        match err {
            EmuError::ExitedEarly { code, stderr_tail } => {
                assert_eq!(code, Some(1));
                assert!(
                    stderr_tail.contains("requires hardware acceleration"),
                    "{stderr_tail}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn wait_ready_matches_a_child_with_a_different_pid() {
        let f = fixture();
        let pidfile = f.tmp.path().join("child.pid");
        let body = r#"sh -c 'printf "avd.id=Fake\navd.dir=@AVD@\ngrpc.port=8554\ngrpc.token=tok\nport.serial=5554\nport.adb=5555\n" > "@RUN@/pid_$$.ini"; exec sleep 60' &
echo $! > "@PIDFILE@"
wait"#
            .replace("@AVD@", &f.ours().display().to_string())
            .replace("@RUN@", &f.run.display().to_string())
            .replace("@PIDFILE@", &pidfile.display().to_string());
        let mut p = f.spawn(&body);
        let info = p
            .wait_ready(std::slice::from_ref(&f.run), Duration::from_secs(10))
            .await
            .unwrap();
        let child = read_pid(&pidfile).await;
        assert_eq!(info.pid, child);
        assert_ne!(Some(info.pid), p.pid());
        assert_eq!(info.grpc_port, Some(8554));
        assert_eq!(info.avd_id.as_deref(), Some("Fake"));
        assert!(p.has_exited().is_none());
        p.kill().await;
        assert!(p.has_exited().is_some());
        assert!(wait_dead(child).await, "the qemu stand-in survived kill");
    }

    #[tokio::test]
    async fn wait_ready_accepts_a_fresh_matching_file() {
        let f = fixture();
        f.plant("Fake", &f.ours(), 8554, 5554);
        let mut p = f.spawn("exec sleep 60");
        let info = p
            .wait_ready(std::slice::from_ref(&f.run), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(info.pid, std::process::id());
        p.kill().await;
    }

    async fn expect_timeout(f: &Fixture) {
        let mut p = f.spawn("exec sleep 60");
        let err = p
            .wait_ready(std::slice::from_ref(&f.run), Duration::from_millis(500))
            .await
            .unwrap_err();
        assert!(matches!(err, EmuError::Timeout), "{err:?}");
        p.kill().await;
    }

    #[tokio::test]
    async fn wait_ready_times_out_without_a_file() {
        expect_timeout(&fixture()).await;
    }

    #[tokio::test]
    async fn wait_ready_rejects_a_stale_file() {
        let f = fixture();
        let file = f.plant("Fake", &f.ours(), 8554, 5554);
        let old = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(old)
            .unwrap();
        expect_timeout(&f).await;
    }

    #[tokio::test]
    async fn wait_ready_rejects_another_avd_id() {
        let f = fixture();
        f.plant("Other", &f.ours(), 8554, 5554);
        expect_timeout(&f).await;
    }

    #[tokio::test]
    async fn wait_ready_rejects_a_foreign_avd_dir() {
        let f = fixture();
        let foreign = f.tmp.path().join("foreign").join("Fake.avd");
        std::fs::create_dir_all(&foreign).unwrap();
        f.plant("Fake", &foreign, 8554, 5554);
        expect_timeout(&f).await;
    }

    #[tokio::test]
    async fn wait_ready_rejects_other_ports() {
        let f = fixture();
        f.plant("Fake", &f.ours(), 9999, 5554);
        expect_timeout(&f).await;
        f.plant("Fake", &f.ours(), 8554, 5600);
        expect_timeout(&f).await;
    }

    #[tokio::test]
    async fn kill_reaches_a_child_after_the_launcher_exited() {
        let f = fixture();
        let pidfile = f.tmp.path().join("gc.pid");
        let mut p = f.spawn(&format!(
            "sleep 60 &\necho $! > '{}'\nexit 0",
            pidfile.display()
        ));
        let gc = read_pid(&pidfile).await;
        for _ in 0..100 {
            if p.has_exited().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(p.has_exited().is_some());
        assert!(pid_alive(gc));
        p.kill().await;
        assert!(wait_dead(gc).await, "the orphaned child survived kill");
    }

    #[tokio::test]
    async fn detach_leaves_the_emulator_running() {
        let f = fixture();
        let pidfile = f.tmp.path().join("gc.pid");
        let p = f.spawn(&format!(
            "sleep 60 &\necho $! > '{}'\nwait",
            pidfile.display()
        ));
        let launcher = p.pid().unwrap();
        let gc = read_pid(&pidfile).await;
        p.detach();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (launcher_alive, gc_alive) = (pid_alive(launcher), pid_alive(gc));
        // Clean up the process group ourselves.
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{launcher}")])
            .status();
        assert!(launcher_alive && gc_alive, "detach stopped the emulator");
    }

    #[tokio::test]
    async fn output_goes_to_a_private_log_file() {
        use std::os::unix::fs::PermissionsExt;
        let f = fixture();
        let mut p = f.spawn("echo to-stdout\necho to-stderr >&2\nexit 2");
        let err = p
            .wait_ready(std::slice::from_ref(&f.run), Duration::from_secs(10))
            .await
            .unwrap_err();
        assert!(matches!(err, EmuError::ExitedEarly { .. }));
        let log = p.log_path().to_path_buf();
        assert!(log.starts_with(&f.paths.logs), "{log:?}");
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(
            text.contains("to-stdout") && text.contains("to-stderr"),
            "{text}"
        );
        assert_eq!(p.output_tail(), "to-stdout\nto-stderr");
        let mode = std::fs::metadata(&log).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// The real situation at quit: the runtime (and with it any pipe readers)
    /// is gone, and the emulator writes again afterwards.
    #[test]
    fn detached_emulator_survives_writing_after_the_runtime_is_gone() {
        let f = fixture();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let p = rt.block_on(async {
            f.spawn("echo before\nsleep 1\necho after\necho after-err >&2\nexec sleep 60")
        });
        let pid = p.pid().unwrap();
        let log = p.log_path().to_path_buf();
        p.detach();
        drop(rt);
        std::thread::sleep(Duration::from_millis(2000));
        let alive = pid_alive(pid);
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .status();
        assert!(alive, "the detached emulator died after writing");
        assert!(
            text.contains("after") && text.contains("after-err"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn dropping_the_process_kills_its_children() {
        let f = fixture();
        let pidfile = f.tmp.path().join("gc.pid");
        let p = f.spawn(&format!(
            "sleep 60 &\necho $! > '{}'\nexec sleep 60",
            pidfile.display()
        ));
        let gc = read_pid(&pidfile).await;
        assert!(pid_alive(gc));
        drop(p);
        assert!(wait_dead(gc).await, "the child survived drop");
    }
}

#[cfg(windows)]
mod windows {
    use super::opts;
    use aemu_emulator::{EmuError, EmulatorProcess, emulator_env};
    use aemu_platform::AppPaths;
    use aemu_testkit::scripts::fake_emulator as script;
    use std::time::Duration;

    #[tokio::test]
    async fn early_exit_reports_stderr_tail() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("root"));
        let bin = script(
            tmp.path(),
            "echo ERROR requires hardware acceleration! 1>&2\r\nexit /b 1",
        );
        let mut p = EmulatorProcess::spawn(
            &bin,
            &opts(),
            &emulator_env(&paths, 5137),
            &paths.avd_home,
            &paths.logs,
        )
        .unwrap();
        let err = p
            .wait_ready(&[tmp.path().join("run")], Duration::from_secs(10))
            .await
            .unwrap_err();
        match err {
            EmuError::ExitedEarly { code, stderr_tail } => {
                assert_eq!(code, Some(1));
                assert!(
                    stderr_tail.contains("requires hardware acceleration"),
                    "{stderr_tail}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn wait_ready_times_out_and_kill_stops_the_process() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("root"));
        let bin = script(tmp.path(), "ping -n 60 127.0.0.1 >nul");
        let mut p = EmulatorProcess::spawn(
            &bin,
            &opts(),
            &emulator_env(&paths, 5137),
            &paths.avd_home,
            &paths.logs,
        )
        .unwrap();
        let err = p
            .wait_ready(&[tmp.path().join("run")], Duration::from_millis(500))
            .await
            .unwrap_err();
        assert!(matches!(err, EmuError::Timeout));
        p.kill().await;
        assert!(p.has_exited().is_some());
    }
}
