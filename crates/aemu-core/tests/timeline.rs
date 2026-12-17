//! The device clock through the core, against a fake adb: read once per
//! device run, again after the device came up again.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::scripts::{AdbRule, argv_words};
use common::certdev::FakeDevice;
use common::*;

fn date_calls(h: &Harness) -> usize {
    argv_words(&h.adb_log)
        .iter()
        .filter(|a| *a == "'date'")
        .count()
}

fn ask(h: &mut Harness, id: &str) -> Result<DeviceClock, UserError> {
    h.send(Command::DeviceClock(id.to_owned()));
    let want = id.to_owned();
    match h.wait_for(
        "the device clock",
        |e| matches!(e, Event::DeviceClock { device, .. } if *device == want),
    ) {
        Event::DeviceClock { clock, .. } => clock,
        _ => unreachable!(),
    }
}

#[test]
fn clock_command_answers_once_per_run() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let mut rules = vec![AdbRule::ok("*\"'date'\"*", "1765880005:+0100\n")];
    rules.extend(dev.rules());
    h.with_adb(&rules);
    let id = h.running(aemu_avd::DeviceKind::PlayStore);

    let first = ask(&mut h, &id).expect("a clock");
    assert_eq!(first.offset_secs, 3600);
    let second = ask(&mut h, &id).expect("the same clock");
    assert_eq!(first, second);
    assert_eq!(date_calls(&h), 1, "read once per run");

    // A new run reads it again.
    h.send(Command::StopDevice(id.clone()));
    h.wait_state(&id, |s| *s == aemu_emulator::RunState::Stopped);
    h.send(Command::StartDevice {
        id: id.clone(),
        cold_boot: false,
        snapshot: None,
        capture: false,
    });
    h.wait_state(&id, |s| *s == aemu_emulator::RunState::Running);
    ask(&mut h, &id).expect("a clock after the restart");
    assert_eq!(date_calls(&h), 2, "read again after a device-up");
}

#[test]
fn a_garbled_clock_is_refused_with_a_message() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let mut rules = vec![AdbRule::ok("*\"'date'\"*", "not a time\n")];
    rules.extend(dev.rules());
    h.with_adb(&rules);
    let id = h.running(aemu_avd::DeviceKind::PlayStore);
    let e = ask(&mut h, &id).expect_err("refused");
    assert!(!e.next_step.is_empty(), "{e:?}");
    assert_eq!(date_calls(&h), 1);
}
