//! Rotate through the core: portrait and landscape take turns, and Android's
//! own rotation (over the private adb) follows the emulator's sensor. Runs
//! against the fake gRPC emulator and a scripted fake adb.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::fake_grpc::{Fake, start};
use aemu_testkit::scripts::{AdbRule, argv};
use common::*;
use std::time::{Duration, Instant};

const TOKEN: &str = "tok-rotate";
const LANDSCAPE: &str = "set_physical_model target=1 [0.0, 0.0, -90.0]";
const PORTRAIT: &str = "set_physical_model target=1 [0.0, 0.0, 0.0]";
const PIN: &str = "'cmd' 'window' 'fixed-to-user-rotation' 'enabled'";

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
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (port, fake, _task) = rt.block_on(start(TOKEN));
        let mut h = Harness::new();
        h.with_adb(rules);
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

#[test]
fn rotate_toggles_portrait_and_landscape_and_android_follows() {
    let a = Attached::new(&[]);
    // On attach Android is pinned and both agree on portrait (auto-rotate
    // was on: no rotation to keep).
    assert_eq!(a.sensor(1), [PORTRAIT]);
    for _ in 0..4 {
        a.rotate();
    }
    assert_eq!(
        a.sensor(5),
        [PORTRAIT, LANDSCAPE, PORTRAIT, LANDSCAPE, PORTRAIT]
    );
    // The pin, auto-rotate off and five user_rotation values; never 2 or 3.
    let cmds = a.android(7);
    let values: Vec<String> = ["0", "1", "0", "1", "0"]
        .iter()
        .map(|v| put("user_rotation", v))
        .collect();
    assert_eq!(user_rotations(&cmds), values, "{cmds:?}");
    // Pinned once per boot, before the first rotation is set.
    assert_eq!(cmds.iter().filter(|c| **c == PIN).count(), 1, "{cmds:?}");
    let pin = cmds.iter().position(|c| *c == PIN).unwrap();
    let auto_off = cmds
        .iter()
        .position(|c| *c == put("accelerometer_rotation", "0"))
        .unwrap();
    let first_set = cmds
        .iter()
        .position(|c| c.contains("'put' 'system' 'user_rotation'"))
        .unwrap();
    assert!(pin < auto_off && auto_off < first_set, "{cmds:?}");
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
fn a_sensor_that_does_not_turn_turns_android_back() {
    let mut a = Attached::new(&[]);
    assert_eq!(a.sensor(1), [PORTRAIT]);
    a.fake
        .fail_physical_model
        .store(true, std::sync::atomic::Ordering::SeqCst);
    a.rotate();
    a.h.wait_error("Couldn't send input");
    // Android followed the Rotate, then went back with the sensor.
    let cmds = a.android(5);
    assert_eq!(
        user_rotations(&cmds),
        [
            put("user_rotation", "0"),
            put("user_rotation", "1"),
            put("user_rotation", "0")
        ],
        "{cmds:?}"
    );
    a.end();
}

/// Attaches to a device whose Android is pinned to `user_rotation`; returns
/// the first sensor rotation and Android rotation the core set.
fn attach_pinned(user_rotation: &str) -> (Attached, String, String) {
    let a = Attached::new(&[
        AdbRule::ok("*\"'get' 'system' 'accelerometer_rotation'\"*", "0\n"),
        AdbRule::ok(
            "*\"'get' 'system' 'user_rotation'\"*",
            &format!("{user_rotation}\n"),
        ),
    ]);
    let sensor = a.sensor(1)[0].clone();
    let android = user_rotations(&a.android(3))[0].clone();
    (a, sensor, android)
}

#[test]
fn attaching_keeps_androids_rotation_and_the_first_rotate_turns_back() {
    let (a, sensor, android) = attach_pinned("1");
    assert_eq!(
        (sensor.as_str(), android),
        (LANDSCAPE, put("user_rotation", "1"))
    );
    a.rotate();
    assert_eq!(a.sensor(2)[1], PORTRAIT);
    assert_eq!(user_rotations(&a.android(4))[1], put("user_rotation", "0"));
    a.end();
}

#[test]
fn upside_down_rotations_become_the_nearest_of_the_two() {
    let (a, sensor, android) = attach_pinned("3");
    assert_eq!(
        (sensor.as_str(), android),
        (LANDSCAPE, put("user_rotation", "1"))
    );
    a.end();
    let (a, sensor, android) = attach_pinned("2");
    assert_eq!(
        (sensor.as_str(), android),
        (PORTRAIT, put("user_rotation", "0"))
    );
    a.end();
}
