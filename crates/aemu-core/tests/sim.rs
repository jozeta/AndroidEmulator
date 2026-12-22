//! Device simulation commands (F1) through the core against the fake gRPC
//! emulator.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_emulator::pb::physical_model_value::{PhysicalType, State as ModelState};
use common::{Attached, Harness};
use std::time::{Duration, Instant};

fn sim(a: &Attached, cmd: SimCommand) {
    a.h.send(Command::Tool {
        id: a.id.clone(),
        cmd: ToolCommand::Sim(cmd),
    });
}

/// The next simulation update of the attached device.
fn next(a: &mut Attached) -> SimUpdate {
    let id = a.id.clone();
    match a.h.wait_tool(&id, |u| matches!(u, ToolUpdate::Sim(_))) {
        ToolUpdate::Sim(u) => u,
        _ => unreachable!(),
    }
}

/// Waits until a recorded call satisfies `pred`; returns the whole log.
fn wait_call(a: &Attached, pred: impl Fn(&str) -> bool) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let calls = a.fake.calls();
        if calls.iter().any(|c| pred(c)) || Instant::now() > deadline {
            return calls;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn battery(level: u8) -> BatteryState {
    BatteryState {
        has_battery: true,
        present: true,
        charger: Charger::Usb,
        level,
        health: BatteryHealth::Overheated,
        status: BatteryStatus::Discharging,
    }
}

#[test]
fn location_is_set_with_the_typed_fix() {
    let mut a = Attached::new(&[]);
    sim(
        &a,
        SimCommand::SetLocation {
            lat: 59.33,
            lon: 18.06,
            alt_m: 25.0,
        },
    );
    assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::SetLocation));
    let fix = a.fake.gps.lock().unwrap().expect("a fix was set");
    assert_eq!(
        (fix.latitude, fix.longitude, fix.altitude),
        (59.33, 18.06, 25.0)
    );
    assert_eq!(fix.satellites, 8);
    assert!(!fix.passive_update);
    a.end();
}

#[test]
fn out_of_range_location_is_refused_before_any_call() {
    let mut a = Attached::new(&[]);
    sim(
        &a,
        SimCommand::SetLocation {
            lat: 91.0,
            lon: 0.0,
            alt_m: 0.0,
        },
    );
    let SimUpdate::Failed(e) = next(&mut a) else {
        panic!("expected a refusal");
    };
    assert!(e.title.contains("latitude"), "{e:?}");
    assert!(a.fake.calls().iter().all(|c| !c.starts_with("set_gps")));
    a.end();
}

#[tokio::test(flavor = "multi_thread")]
async fn fingerprint_presses_then_releases_after_500_ms() {
    tokio::task::spawn_blocking(|| {
        let mut a = Attached::new(&[]);
        let sent = Instant::now();
        sim(&a, SimCommand::Fingerprint(3));
        assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::Fingerprint));
        let press = "send_fingerprint touching=true id=3";
        let release = "send_fingerprint touching=false id=3";
        let calls = wait_call(&a, |c| c == press);
        assert!(calls.iter().any(|c| c == press), "{calls:?}");
        let calls = wait_call(&a, |c| c == release);
        let released = sent.elapsed();
        let at_press = calls.iter().position(|c| c == press).expect("pressed");
        let at_release = calls.iter().position(|c| c == release).expect("released");
        assert!(at_press < at_release, "{calls:?}");
        // The command was sent before the press, so the release (sent 500 ms
        // after the press) can't show up sooner than 500 ms after sending.
        assert!(released >= Duration::from_millis(500), "{released:?}");
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.starts_with("send_fingerprint"))
                .count(),
            2,
            "{calls:?}"
        );
        a.end();
    })
    .await
    .unwrap();
}

#[test]
fn fingers_1_to_10_only() {
    let mut a = Attached::new(&[]);
    for finger in [0u8, 11, 255] {
        sim(&a, SimCommand::Fingerprint(finger));
        let SimUpdate::Failed(e) = next(&mut a) else {
            panic!("finger {finger} should be refused");
        };
        assert!(e.title.contains("1 to 10"), "{e:?}");
    }
    assert!(
        a.fake
            .calls()
            .iter()
            .all(|c| !c.starts_with("send_fingerprint")),
        "nothing sent for a refused finger"
    );
    for finger in [1u8, 10] {
        sim(&a, SimCommand::Fingerprint(finger));
        assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::Fingerprint));
    }
    a.end();
}

#[tokio::test(flavor = "multi_thread")]
async fn first_battery_change_snapshots_and_reset_restores() {
    tokio::task::spawn_blocking(|| {
        let mut a = Attached::new(&[]);
        // What the emulator reports before any change.
        {
            let mut b = a.fake.battery.lock().unwrap();
            b.charge_level = 77;
            b.charger = 0; // none
            b.status = 2; // DISCHARGING
        }
        let baseline = BatteryState {
            has_battery: true,
            present: true,
            charger: Charger::None,
            level: 77,
            health: BatteryHealth::Good,
            status: BatteryStatus::Discharging,
        };
        sim(&a, SimCommand::SetBattery(battery(20)));
        assert_eq!(next(&mut a), SimUpdate::BatteryBaseline(baseline));
        assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::SetBattery));
        sim(&a, SimCommand::SetBattery(battery(5)));
        assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::SetBattery));
        let calls: Vec<String> = a
            .fake
            .calls()
            .into_iter()
            .filter(|c| c.contains("battery"))
            .collect();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(calls[0], "get_battery", "snapshot first, once: {calls:?}");
        assert!(calls[1].contains("level=20"), "{calls:?}");
        assert!(calls[2].contains("level=5"), "{calls:?}");
        sim(&a, SimCommand::ResetBattery);
        assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::ResetBattery));
        let calls: Vec<String> = a
            .fake
            .calls()
            .into_iter()
            .filter(|c| c.contains("battery"))
            .collect();
        assert_eq!(calls.len(), 4, "reset reads nothing again: {calls:?}");
        assert_eq!(
            calls[3], "set_battery has=true present=true charger=0 level=77 health=0 status=2",
            "the snapshot's values are sent back"
        );
        let now = *a.fake.battery.lock().unwrap();
        assert_eq!((now.charge_level, now.charger, now.status), (77, 0, 2));
        a.end();
    })
    .await
    .unwrap();
}

#[test]
fn reset_without_a_change_sends_nothing() {
    let mut a = Attached::new(&[]);
    sim(&a, SimCommand::ResetBattery);
    assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::ResetBattery));
    assert!(a.fake.calls().iter().all(|c| !c.contains("battery")));
    a.end();
}

#[test]
fn rotation_degrees_minus_180_to_180() {
    let mut a = Attached::new(&[]);
    for bad in [
        vec![180.1, 0.0, 0.0],
        vec![0.0, -180.1, 0.0],
        vec![0.0, 0.0, f32::NAN],
        vec![0.0, 0.0],
    ] {
        sim(
            &a,
            SimCommand::SetSensor {
                target: SensorTarget::Rotation,
                values: bad.clone(),
            },
        );
        assert!(
            matches!(next(&mut a), SimUpdate::Failed(_)),
            "{bad:?} should be refused"
        );
    }
    let before = a.sensor(0).len();
    sim(
        &a,
        SimCommand::SetSensor {
            target: SensorTarget::Rotation,
            values: vec![-180.0, 45.0, 180.0],
        },
    );
    assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::SetSensor));
    let sent = a.sensor(before + 1);
    assert_eq!(sent.len(), before + 1, "only the good rotation went out");
    assert!(sent[before].contains("[-180.0, 45.0, 180.0]"), "{sent:?}");
    a.end();
}

#[test]
fn ambient_sensor_and_posture_are_sent() {
    let mut a = Attached::new(&[]);
    sim(
        &a,
        SimCommand::SetSensor {
            target: SensorTarget::Light,
            values: vec![12_345.0],
        },
    );
    assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::SetSensor));
    sim(&a, SimCommand::SetPosture(Posture::Tent));
    assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::SetPosture));
    let calls = a.fake.calls();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("set_physical_model") && c.contains("[12345.0]")),
        "{calls:?}"
    );
    assert!(
        calls.iter().any(|c| c.starts_with("set_posture")),
        "{calls:?}"
    );
    a.end();
}

#[test]
fn hinge_probe_reports_absent() {
    let mut a = Attached::new(&[]);
    sim(&a, SimCommand::ProbeHinge);
    assert_eq!(next(&mut a), SimUpdate::HingePresent(false));
    assert!(
        a.fake
            .calls()
            .iter()
            .any(|c| c.starts_with("get_physical_model")),
        "the hinge was asked for"
    );
    // A foldable answers OK for HINGE_ANGLE0.
    a.fake.physical.lock().unwrap().insert(
        PhysicalType::HingeAngle0 as i32,
        (ModelState::Ok as i32, vec![90.0]),
    );
    sim(&a, SimCommand::ProbeHinge);
    assert_eq!(next(&mut a), SimUpdate::HingePresent(true));
    a.end();
}

#[test]
fn phone_reply_from_fake_bad_number() {
    let mut a = Attached::new(&[]);
    *a.fake.phone_response.lock().unwrap() = 2; // BadNumber
    sim(
        &a,
        SimCommand::Phone {
            op: PhoneOp::Ring,
            number: "+46701234567".into(),
        },
    );
    assert_eq!(next(&mut a), SimUpdate::PhoneReply(PhoneResult::BadNumber));
    // A refusal is no success: no Done follows; the next update is the
    // answer to the next command.
    *a.fake.phone_response.lock().unwrap() = 0; // OK
    sim(
        &a,
        SimCommand::Sms {
            sender: "BANK OTP".into(),
            text: "Your code is 123456".into(),
        },
    );
    assert_eq!(next(&mut a), SimUpdate::PhoneReply(PhoneResult::Ok));
    assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::Sms));
    sim(&a, SimCommand::SetOwnNumber("+15551234".into()));
    assert_eq!(next(&mut a), SimUpdate::PhoneReply(PhoneResult::Ok));
    assert_eq!(next(&mut a), SimUpdate::Done(SimCommandKind::SetOwnNumber));
    // A number the rule refuses never reaches the emulator.
    let phones = |a: &Attached| {
        a.fake
            .calls()
            .iter()
            .filter(|c| c.starts_with("send_phone"))
            .count()
    };
    let before = phones(&a);
    sim(
        &a,
        SimCommand::Phone {
            op: PhoneOp::Ring,
            number: "12".into(),
        },
    );
    assert!(matches!(next(&mut a), SimUpdate::Failed(_)));
    assert_eq!(phones(&a), before);
    a.end();
}

#[test]
fn refused_when_device_not_running() {
    let mut h = Harness::new();
    let id = h.create("Phone");
    h.start(h.options("sleep 600 &\nwait"));
    for cmd in [
        SimCommand::SetLocation {
            lat: 1.0,
            lon: 2.0,
            alt_m: 0.0,
        },
        SimCommand::Fingerprint(1),
        SimCommand::SetBattery(battery(50)),
        SimCommand::ResetBattery,
        SimCommand::ProbeHinge,
    ] {
        h.send(Command::Tool {
            id: id.clone(),
            cmd: ToolCommand::Sim(cmd),
        });
        let u = h.wait_tool(&id, |u| matches!(u, ToolUpdate::Sim(_)));
        let ToolUpdate::Sim(SimUpdate::Failed(e)) = u else {
            panic!("expected a refusal, got {u:?}");
        };
        assert!(e.title.contains("isn't running"), "{e:?}");
    }
}
