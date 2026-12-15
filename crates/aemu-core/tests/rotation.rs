//! Rotate through the core: portrait and landscape take turns, and Android's
//! own rotation (over the private adb) follows the emulator's sensor, which
//! is the source of truth on attach and snapshot load. Runs against the fake
//! gRPC emulator and a scripted fake adb.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::scripts::AdbRule;
use common::*;
use std::time::{Duration, Instant};

const LANDSCAPE: &str = "set_physical_model target=1 [0.0, 0.0, 90.0]";
const PORTRAIT: &str = "set_physical_model target=1 [0.0, 0.0, 0.0]";
const PIN: &str = "'cmd' 'window' 'fixed-to-user-rotation' 'enabled'";
const UNPIN: &str = "'cmd' 'window' 'fixed-to-user-rotation' 'default'";

fn put(key: &str, value: &str) -> String {
    format!("'settings' 'put' 'system' '{key}' '{value}'")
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

/// A device-scoped failure: it comes as the device's own notice (its window
/// shows it, or the library if no window is open), never as a plain error.
fn device_error(a: &mut Attached, title_part: &str) -> UserError {
    let id = a.id.clone();
    let u = a.h.wait_tool(
        &id,
        |u| matches!(u, ToolUpdate::Failed(e) if e.title.contains(title_part)),
    );
    assert!(
        !a.h.seen
            .iter()
            .any(|e| matches!(e, Event::Error(u) if u.title.contains(title_part))),
        "{:?}",
        a.h.seen
    );
    match u {
        ToolUpdate::Failed(e) => e,
        _ => unreachable!(),
    }
}

#[test]
fn a_failed_android_rotation_still_turns_the_emulator_and_says_so() {
    let mut a = Attached::new(&[AdbRule::ok("*\"'fixed-to-user-rotation'\"*", "").exit(1)]);
    assert_eq!(a.sensor(1), [PORTRAIT]);
    a.rotate();
    let e = device_error(&mut a, "didn't turn");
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
    device_error(&mut a, "Couldn't send input");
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

#[test]
fn a_slow_android_rotation_does_not_hold_up_touches() {
    // Pinning Android (the landscape part of a Rotate) takes 3 s.
    let a = Attached::new(&[AdbRule::ok(&format!("*\"{PIN}\"*"), "").then("sleep 3")]);
    assert_eq!(a.android(3), portrait());
    a.rotate();
    a.h.send(Command::Touch {
        id: a.id.clone(),
        x: 7,
        y: 8,
        pressed: true,
    });
    let deadline = Instant::now() + Duration::from_millis(1500);
    while !a
        .fake
        .calls()
        .iter()
        .any(|c| c.starts_with("send_touch 7 8"))
    {
        assert!(Instant::now() < deadline, "{:?}", a.fake.calls());
        std::thread::sleep(Duration::from_millis(20));
    }
    // The sensor turned before the touch, and Android still follows.
    let calls = a.fake.calls();
    let turned = calls.iter().position(|c| c == LANDSCAPE);
    let touched = calls.iter().position(|c| c.starts_with("send_touch 7 8"));
    assert!(turned.is_some() && turned < touched, "{calls:?}");
    assert_eq!(a.android(6), [portrait(), landscape()].concat());
    a.end();
}
