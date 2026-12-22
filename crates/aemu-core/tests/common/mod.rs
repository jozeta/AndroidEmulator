//! Shared harness for the core's integration tests: a fake emulator, a fake
//! adb and the core started against them. Unix only (the fakes are shell
//! scripts).
#![cfg(unix)]
#![allow(dead_code)]

pub mod certdev;

use aemu_core::*;
use aemu_testkit::fake_grpc::{self, Fake};
use aemu_testkit::scripts::{
    AdbRule, argv_words as argv, discovery_emulator, fake_adb, scripted_adb,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const RUN_FOREVER: &str = "sleep 600 &\nwait";

pub const WAIT: Duration = Duration::from_secs(10);

pub struct Harness {
    pub tmp: tempfile::TempDir,
    pub paths: AppPaths,
    pub run: PathBuf,
    pub adb_log: PathBuf,
    /// A free port per harness: tests run in parallel, each with its own
    /// private adb server port.
    pub adb_port: u16,
    pub handle: Option<CoreHandle>,
    pub seen: Vec<Event>,
    /// The key store every core of this harness gets (never the OS one).
    pub keys: std::sync::Arc<aemu_platform::MemoryKeyStore>,
    /// Host isolation rules on Research devices (off by default: they root
    /// the device and add adb calls that tests counting calls don't expect;
    /// the proxy tests turn it on).
    pub host_isolation: bool,
    /// The Frida server start script's time limit (tests of a hung start
    /// shorten it).
    pub frida_start_timeout: Duration,
}

fn free_port() -> Option<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
    l.local_addr().ok().map(|a| a.port())
}

/// Console and gRPC ports for a fake emulator, from the OS: tests never use
/// the emulator's own range (5554 and up), where a real one may run.
fn os_ports(in_use: &[u16]) -> Option<(u16, u16)> {
    (0..20).find_map(|_| {
        let pair = (free_port()?, free_port()?);
        (pair.0 != pair.1 && !in_use.contains(&pair.0) && !in_use.contains(&pair.1)).then_some(pair)
    })
}

pub fn private_dir(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
}

impl Harness {
    pub fn new() -> Harness {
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
            keys: std::sync::Arc::new(aemu_platform::MemoryKeyStore::new()),
            host_isolation: false,
            frida_start_timeout: Duration::from_secs(15),
        }
    }

    pub fn bin(&self) -> PathBuf {
        self.tmp.path().join("bin")
    }

    pub fn exports(&self) -> PathBuf {
        self.tmp.path().join("exports")
    }

    pub fn pictures(&self) -> PathBuf {
        self.tmp.path().join("pictures")
    }

    pub fn options(&self, emulator_after: &str) -> CoreOptions {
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
            pick_ports: Some(Box::new(os_ports)),
            screen_poll_interval: Duration::from_millis(50),
            exports_dir: Some(self.exports()),
            keystore: Some(self.keys.clone()),
            verify_timeout: Duration::from_secs(20),
            host_isolation: self.host_isolation,
            frida_start_timeout: self.frida_start_timeout,
        }
    }

    /// Options for a spawned device that talks to in-process fakes: the
    /// core is made to pick `console` and `grpc` (the fakes' ports) and
    /// connects over gRPC with the fake emulator's token `tok`.
    pub fn options_with_ports(&self, console: u16, grpc: u16) -> CoreOptions {
        let mut opts = self.options(RUN_FOREVER);
        opts.skip_grpc = false;
        opts.pick_ports = Some(Box::new(move |_| Some((console, grpc))));
        opts
    }

    /// The file [`Harness::options_logging_argv`]'s emulator writes to.
    pub fn emulator_argv_log(&self) -> PathBuf {
        self.tmp.path().join("emulator-argv.log")
    }

    /// [`Harness::options`] whose emulator first appends its arguments (one
    /// per line, then `--end--`) to [`Harness::emulator_argv_log`].
    pub fn options_logging_argv(&self) -> CoreOptions {
        let mut opts = self.options(RUN_FOREVER);
        let inner = opts.emulator_bin.clone().unwrap();
        let log = self.emulator_argv_log();
        let body = format!(
            "printf '%s\\n' \"$@\" >> '{log}'\necho '--end--' >> '{log}'\nexec '{inner}' \"$@\"",
            log = log.display(),
            inner = inner.display()
        );
        opts.emulator_bin = Some(aemu_testkit::scripts::write_script(
            &self.bin(),
            "logging-emulator",
            &body,
        ));
        opts
    }

    /// The argument lists of every emulator launch so far (see
    /// [`Harness::options_logging_argv`]).
    pub fn emulator_launches(&self) -> Vec<Vec<String>> {
        let text = std::fs::read_to_string(self.emulator_argv_log()).unwrap_or_default();
        let mut out = vec![];
        let mut cur = vec![];
        for line in text.lines() {
            if line == "--end--" {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.push(line.to_string());
            }
        }
        out
    }

    pub fn write_console_token(&self, token: &str) {
        let home = self.tmp.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".emulator_console_auth_token"), token).unwrap();
    }

    /// `port.serial` of every discovery file in the run folder.
    pub fn console_ports(&self) -> Vec<u16> {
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

    pub fn start(&mut self, opts: CoreOptions) {
        self.handle = Some(start_with(self.paths.clone(), Box::new(|_| {}), opts));
    }

    pub fn handle(&self) -> &CoreHandle {
        self.handle.as_ref().unwrap()
    }

    pub fn send(&self, c: Command) {
        self.handle().commands.send(c).unwrap();
    }

    /// The next event matching `pred` (all events are kept in `seen`).
    pub fn wait_for(&mut self, what: &str, pred: impl Fn(&Event) -> bool) -> Event {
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

    /// Keeps every event that arrives within `wait` in `seen`.
    pub fn drain(&mut self, wait: std::time::Duration) {
        let deadline = Instant::now() + wait;
        while let Ok(e) = self
            .handle()
            .events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            self.seen.push(e);
        }
    }

    /// Waits until the device list shows `id` in a wanted state; the
    /// latest list already received counts too.
    pub fn wait_state(&mut self, id: &str, want: impl Fn(&RunState) -> bool) -> RunState {
        let latest = self.seen.iter().rev().find_map(|e| state_in(e, id));
        if let Some(s) = latest.filter(&want) {
            return s;
        }
        let e = self.wait_for("a device state", |e| {
            state_in(e, id).as_ref().is_some_and(&want)
        });
        state_in(&e, id).unwrap()
    }

    pub fn wait_error(&mut self, title_part: &str) -> UserError {
        match self.wait_for(
            title_part,
            |e| matches!(e, Event::Error(u) if u.title.contains(title_part)),
        ) {
            Event::Error(u) => u,
            _ => unreachable!(),
        }
    }

    pub fn create_kind(&self, name: &str, kind: DeviceKind) -> String {
        aemu_avd::create_avd(&self.paths.avd_home, &spec_kind(name, kind))
            .unwrap()
            .id
    }

    /// Replaces the fake adb with one that answers by `rules`, after the
    /// rules a Research device needs to become root. Call before `start`.
    pub fn with_adb(&self, rules: &[AdbRule]) {
        self.with_adb_first(&[], rules);
    }

    /// [`Self::with_adb`] with `first` matched before the root rules (to make
    /// `adb root` fail, say).
    pub fn with_adb_first(&self, first: &[AdbRule], rules: &[AdbRule]) {
        let mut all = first.to_vec();
        all.extend([
            // `adb ... root` ends with it (a device script may contain " root").
            AdbRule::ok("*\" root\"", "restarting adbd as root\n"),
            AdbRule::ok("*\"'id' '-u'\"*", "0\n"),
        ]);
        all.extend(rules.iter().cloned());
        scripted_adb(&self.bin(), &all);
    }

    /// The next tool update for `id` that `pred` accepts.
    pub fn wait_tool(&mut self, id: &str, pred: impl Fn(&ToolUpdate) -> bool) -> ToolUpdate {
        let want = id.to_string();
        match self.wait_for(
            "a tool update",
            |e| matches!(e, Event::Tool { id, update, .. } if *id == want && pred(update)),
        ) {
            Event::Tool { update, .. } => update,
            _ => unreachable!(),
        }
    }

    /// Creates a device of `kind`, starts the core and the device, and waits
    /// until it runs. Returns the device id.
    pub fn running(&mut self, kind: DeviceKind) -> String {
        self.running_prepared(kind, |_, _| {})
    }

    /// [`Self::running`] with `prepare(harness, id)` run on the new device
    /// before the core starts (to change its `aemu.toml`, say).
    pub fn running_prepared(
        &mut self,
        kind: DeviceKind,
        prepare: impl FnOnce(&Harness, &str),
    ) -> String {
        let id = self.create_kind("Phone", kind);
        prepare(self, &id);
        self.start(self.options(RUN_FOREVER));
        self.send(Command::StartDevice {
            id: id.clone(),
            cold_boot: false,
            snapshot: None,
            capture: false,
        });
        self.wait_state(&id, |s| *s == RunState::Running);
        id
    }

    pub fn create(&self, name: &str) -> String {
        aemu_avd::create_avd(&self.paths.avd_home, &spec(name))
            .unwrap()
            .id
    }

    pub fn quit(&mut self, stop_devices: bool) {
        if !stop_devices {
            self.send(Command::UpdateSettings(Settings {
                adb_port: self.adb_port,
                channel: Channel::Stable,
                stop_devices_on_quit: false,
                ..Settings::default()
            }));
            self.wait_for("settings", |e| matches!(e, Event::Settings { .. }));
        }
        self.send(Command::Quit);
        self.wait_for("QuitReady", |e| matches!(e, Event::QuitReady));
        self.handle.take().unwrap().join();
    }

    pub fn emulator_pid(&self, id: &str) -> u32 {
        std::fs::read_to_string(self.run.join(format!("{id}.pid")))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// A discovery file for `pid` naming AVD `id` of our AVD home.
    pub fn plant_discovery(&self, pid: u32, id: &str, extra: &str) {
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

impl Harness {
    /// Kills the fake emulators of this harness that still run (a device
    /// the test left running, or a test that failed). Each fake writes its
    /// pid to `<run>/<id>.pid` and leads its own process group; a pid is
    /// only signalled while it still runs this harness's fake.
    fn kill_fakes(&self) {
        let Ok(dir) = std::fs::read_dir(&self.run) else {
            return;
        };
        let fake = self.bin().join("fake-emulator").display().to_string();
        for entry in dir.flatten() {
            let p = entry.path();
            if p.extension().is_none_or(|e| e != "pid") {
                continue;
            }
            let Some(pid) = std::fs::read_to_string(&p)
                .ok()
                .and_then(|t| t.trim().parse::<u32>().ok())
            else {
                continue;
            };
            let running = std::process::Command::new("ps")
                .args(["-o", "command=", "-p", &pid.to_string()])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains(&fake))
                .unwrap_or(false);
            if running {
                let _ = std::process::Command::new("kill")
                    .args(["-KILL", "--", &format!("-{pid}")])
                    .status();
            }
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.commands.send(Command::Quit);
            h.join();
        }
        self.kill_fakes();
    }
}

pub fn spec(name: &str) -> AvdSpec {
    spec_kind(name, DeviceKind::Research)
}

pub fn spec_kind(name: &str, kind: DeviceKind) -> AvdSpec {
    let profile = builtin_profiles()
        .into_iter()
        .find(|p| p.id == "pixel_9")
        .unwrap();
    AvdSpec {
        display_name: name.into(),
        kind,
        api_level: "36".into(),
        abi: "arm64-v8a".into(),
        ram_mb: profile.ram_mb,
        storage_gb: profile.storage_gb,
        cores: profile.cores,
        profile,
    }
}

pub fn state_in(e: &Event, id: &str) -> Option<RunState> {
    match e {
        Event::Devices(list) => list.iter().find(|d| d.id == id).map(|d| d.state.clone()),
        _ => None,
    }
}

/// gRPC token of the fake emulator behind [`Attached`].
pub const TOKEN: &str = "tok-rotate";

/// An attached running device (a sleeping process with a discovery file
/// naming the fake emulator), with adb answering by `rules`.
pub struct Attached {
    pub h: Harness,
    pub id: String,
    pub fake: Fake,
    child: std::process::Child,
    _rt: tokio::runtime::Runtime,
}

impl Attached {
    pub fn new(rules: &[AdbRule]) -> Attached {
        Attached::with_sensor(rules, 0.0)
    }

    /// Attaches with the emulator's rotation sensor at `z` degrees.
    pub fn with_sensor(rules: &[AdbRule], z: f32) -> Attached {
        Attached::prepared(rules, z, |_, _| {})
    }

    /// [`Attached::with_sensor`] that runs `prepare(harness, device id)`
    /// before the core starts (to write settings or certificates).
    pub fn prepared(rules: &[AdbRule], z: f32, prepare: impl FnOnce(&Harness, &str)) -> Attached {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (port, fake, _task) = rt.block_on(fake_grpc::start(TOKEN));
        *fake.rotation_z.lock().unwrap() = z;
        let mut h = Harness::new();
        // Booted unless a rule says otherwise.
        let mut rules = rules.to_vec();
        rules.push(AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", "1\n"));
        h.with_adb(&rules);
        let id = h.create("Phone");
        let child = std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .unwrap();
        h.plant_discovery(
            child.id(),
            &id,
            &format!("port.serial=5554\ngrpc.port={port}\ngrpc.token={TOKEN}\n"),
        );
        prepare(&h, &id);
        let mut opts = h.options(RUN_FOREVER);
        opts.skip_grpc = false;
        h.start(opts);
        h.wait_state(&id, |s| *s == RunState::Running);
        Attached {
            h,
            id,
            fake,
            child,
            _rt: rt,
        }
    }

    pub fn rotate(&self) {
        self.h.send(Command::Rotate(self.id.clone()));
    }

    /// The sensor rotations sent so far, once there are `n`.
    pub fn sensor(&self, n: usize) -> Vec<String> {
        let deadline = Instant::now() + WAIT;
        loop {
            let calls: Vec<String> = self
                .fake
                .calls()
                .into_iter()
                .filter(|c| c.starts_with("set_physical_model"))
                .collect();
            if calls.len() >= n || Instant::now() > deadline {
                return calls;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The device-shell commands about rotation adb ran, once `n` of them
    /// set something.
    pub fn android(&self, n: usize) -> Vec<String> {
        let deadline = Instant::now() + WAIT;
        loop {
            // Every adb call starts with `-P <port>`.
            let mut cmds: Vec<Vec<String>> = vec![];
            for line in argv(&self.h.adb_log) {
                if line == "-P" {
                    cmds.push(vec![]);
                }
                if let Some(c) = cmds.last_mut() {
                    c.push(line);
                }
            }
            let rotation: Vec<String> = cmds
                .iter()
                .filter_map(|c| {
                    let at = c.iter().position(|a| a == "shell")?;
                    Some(c[at + 1..].join(" "))
                })
                .filter(|c| c.contains("rotation"))
                .collect();
            let sets = rotation.iter().filter(|c| !c.contains("'get'")).count();
            if sets >= n || Instant::now() > deadline {
                return rotation;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Ends the "emulator" process: the core sees the device stop.
    pub fn kill_emulator(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub fn end(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.h.quit(false);
    }
}

impl Drop for Attached {
    /// Also after a failed assertion: the sleeping "emulator" must not
    /// outlive the test (it would hold the test's output pipe open).
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
