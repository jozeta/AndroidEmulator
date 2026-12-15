//! Rotate through the core: portrait and landscape take turns, and Android's
//! own rotation (over the private adb) follows the emulator's sensor, which
//! is the source of truth on attach and snapshot load. Runs against the fake
//! gRPC emulator and a scripted fake adb.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::fake_grpc::{Fake, start};
use aemu_testkit::scripts::{AdbRule, argv};
use common::*;
use std::time::{Duration, Instant};

const TOKEN: &str = "tok-rotate";
const LANDSCAPE: &str = "set_physical_model target=1 [0.0, 0.0, 90.0]";
const PORTRAIT: &str = "set_physical_model target=1 [0.0, 0.0, 0.0]";
const PIN: &str = "'cmd' 'window' 'fixed-to-user-rotation' 'enabled'";
const UNPIN: &str = "'cmd' 'window' 'fixed-to-user-rotation' 'default'";

fn put(key: &str, value: &str) -> String {
    format!("'settings' 'put' 'system' '{key}' '{value}'")
}

/// An attached running device (a sleeping process with a discovery file
/// naming the fake emulator), with adb answering by `rules`.
struct Attached {
    h: Harness,
    id: String,
    fake: Fake,
    child: std::process::Child,
    _rt: tokio::runtime::Runtime,
}

impl Attached {
    fn new(rules: &[AdbRule]) -> Attached {
        Attached::with_sensor(rules, 0.0)
    }

    /// Attaches with the emulator's rotation sensor at `z` degrees.
    fn with_sensor(rules: &[AdbRule], z: f32) -> Attached {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (port, fake, _task) = rt.block_on(start(TOKEN));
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

    fn rotate(&self) {
        self.h.send(Command::Rotate(self.id.clone()));
    }

    /// The sensor rotations sent so far, once there are `n`.
    fn sensor(&self, n: usize) -> Vec<String> {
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
    fn android(&self, n: usize) -> Vec<String> {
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

    fn end(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.h.quit(false);
    }
}

fn user_rotations(cmds: &[String]) -> Vec<String> {
    cmds.iter()
        .filter(|c| c.contains("'put' 'system' 'user_rotation'"))
        .cloned()
        .collect()
}

/// Android's settings for portrait and landscape, in order.
fn portrait() -> Vec<String> {
    vec![
        put("user_rotation", "0"),
        UNPIN.into(),
        put("accelerometer_rotation", "1"),
    ]
}

fn landscape() -> Vec<String> {
    vec![
        PIN.into(),
        put("accelerometer_rotation", "0"),
        put("user_rotation", "1"),
    ]
}

#[test]
fn rotate_toggles_portrait_and_landscape_and_android_follows() {
    let a = Attached::new(&[]);
    // On attach the sensor (portrait) is read and Android gets portrait.
    assert_eq!(a.sensor(1), [PORTRAIT]);
    assert_eq!(a.android(3), portrait());
    for _ in 0..4 {
        a.rotate();
    }
    assert_eq!(
        a.sensor(5),
        [PORTRAIT, LANDSCAPE, PORTRAIT, LANDSCAPE, PORTRAIT]
    );
    // Landscape pins Android at ROTATION_90; portrait gives it its defaults.
    // Never 2 or 3 (upside down).
    let want: Vec<String> = [portrait(), landscape(), portrait(), landscape(), portrait()].concat();
    assert_eq!(a.android(15), want);
    a.end();
}

#[test]
fn a_failed_android_rotation_still_turns_the_emulator_and_says_so() {
    let mut a = Attached::new(&[AdbRule::ok("*\"'fixed-to-user-rotation'\"*", "").exit(1)]);
    assert_eq!(a.sensor(1), [PORTRAIT]);
    a.rotate();
    let e = a.h.wait_error("didn't turn");
    assert!(!e.details.is_empty(), "{e:?}");
    assert_eq!(a.sensor(2), [PORTRAIT, LANDSCAPE]);
    a.end();
}

#[test]
fn a_sensor_that_does_not_turn_leaves_android_alone() {
    let mut a = Attached::new(&[]);
    assert_eq!(a.sensor(1), [PORTRAIT]);
    assert_eq!(a.android(3), portrait());
    a.fake
        .fail_physical_model
        .store(true, std::sync::atomic::Ordering::SeqCst);
    a.rotate();
    a.h.wait_error("Couldn't send input");
    // The sensor turns first: it failed, so Android was never asked. The
    // next Rotate (sensor working again) tries landscape again, and Android
    // gets nothing in between.
    a.fake
        .fail_physical_model
        .store(false, std::sync::atomic::Ordering::SeqCst);
    a.rotate();
    assert_eq!(a.sensor(3), [PORTRAIT, LANDSCAPE, LANDSCAPE]);
    assert_eq!(a.android(6), [portrait(), landscape()].concat());
    a.end();
}

#[test]
fn a_slow_adb_during_the_sync_does_not_hold_up_touches() {
    // Each boot probe takes 3 s (a busy device).
    let a =
        Attached::new(
            &[AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", "1\n").then("sleep 3")],
        );
    a.h.send(Command::Touch {
        id: a.id.clone(),
        x: 5,
        y: 6,
        pressed: true,
    });
    let deadline = Instant::now() + Duration::from_millis(1500);
    while !a
        .fake
        .calls()
        .iter()
        .any(|c| c.starts_with("send_touch 5 6"))
    {
        assert!(Instant::now() < deadline, "{:?}", a.fake.calls());
        std::thread::sleep(Duration::from_millis(20));
    }
    // The sync still finishes.
    assert_eq!(a.android(3), portrait());
    a.end();
}

#[test]
fn attaching_follows_the_sensor_and_the_first_rotate_turns_back() {
    // Left in landscape by an older version, at -90 degrees.
    let a = Attached::with_sensor(&[], -90.0);
    // The sensor is set to +90 (upright with ROTATION_90) and Android pinned.
    assert_eq!(a.sensor(1), [LANDSCAPE]);
    assert_eq!(a.android(3), landscape());
    a.rotate();
    assert_eq!(a.sensor(2), [LANDSCAPE, PORTRAIT]);
    assert_eq!(a.android(6), [landscape(), portrait()].concat());
    a.end();
}

#[test]
fn the_sync_waits_for_a_device_that_is_still_offline() {
    // adb says "device offline" to the first boot probe, then it is up.
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("online");
    let offline_once = format!(
        "if [ -e '{m}' ]; then echo 1; exit 0; fi; touch '{m}'; echo 'adb: device offline' >&2; exit 1",
        m = mark.display()
    );
    let a = Attached::with_sensor(
        &[AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", "").then(&offline_once)],
        90.0,
    );
    assert_eq!(a.android(3), landscape());
    assert!(mark.exists());
    a.end();
}

#[test]
fn loading_a_snapshot_syncs_the_rotation_again() {
    let a = Attached::new(&[]);
    assert_eq!(a.android(3), portrait());
    a.fake.snapshots.lock().unwrap().push("turned".into());
    // The snapshot was saved in landscape: loading it turns the sensor.
    *a.fake.rotation_z.lock().unwrap() = 90.0;
    a.h.send(Command::LoadSnapshot {
        id: a.id.clone(),
        name: "turned".into(),
    });
    assert_eq!(a.android(6), [portrait(), landscape()].concat());
    // Rotate now goes back to portrait.
    a.rotate();
    assert_eq!(a.android(9), [portrait(), landscape(), portrait()].concat());
    a.end();
}
