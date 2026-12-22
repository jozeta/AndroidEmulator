//! Network conditions, Doze and App Standby (F7) through the core, against
//! the fake console and a scripted adb, and their Timeline markers.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::scripts::{AM_GET_INACTIVE_IDLE, AdbRule, argv};
use common::{Attached, Harness};
use std::time::Duration;

fn net(h: &Harness, id: &str, cmd: NetCommand) {
    h.send(Command::Tool {
        id: id.to_owned(),
        cmd: ToolCommand::Net(cmd),
    });
}

/// The next answer to a `NetCommand`: its reply, or the failure.
fn answer(h: &mut Harness, id: &str) -> Result<String, UserError> {
    answer_naming(h, id).1
}

/// The next answer to a `NetCommand`, with the command it names.
fn answer_naming(h: &mut Harness, id: &str) -> (NetCommand, Result<String, UserError>) {
    match h.wait_tool(id, |u| {
        matches!(u, ToolUpdate::Net(_) | ToolUpdate::NetFailed { .. })
    }) {
        ToolUpdate::Net(r) => (r.cmd, Ok(r.text)),
        ToolUpdate::NetFailed { cmd, error } => (cmd, Err(error)),
        _ => unreachable!(),
    }
}

/// The kinds of the latest `TimelineMarkers` of `id` seen so far.
fn markers_of(h: &Harness, id: &str) -> Vec<MarkerKind> {
    h.seen
        .iter()
        .rev()
        .find_map(|e| match e {
            Event::TimelineMarkers { device, markers } if device == id => {
                Some(markers.iter().map(|m| m.what.clone()).collect())
            }
            _ => None,
        })
        .unwrap_or_default()
}

#[test]
fn console_line_reaches_fake_console() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (grpc, _fake, _task) = rt.block_on(aemu_testkit::fake_grpc::start("tok"));
    let (console, fake_console, _ctask) = rt.block_on(aemu_testkit::fake_console::start("ctok"));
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

    // Reads and the cellular state: the reply comes back plain, and nothing
    // is marked.
    net(&h, &id, NetCommand::Status);
    // Every answer names the command it answers.
    let (cmd, status) = answer_naming(&mut h, &id);
    assert_eq!(cmd, NetCommand::Status);
    let status = status.unwrap();
    assert!(status.contains("download speed:"), "{status}");
    assert!(!status.contains('\r'));
    net(&h, &id, NetCommand::GsmData(GsmState::Roaming));
    answer(&mut h, &id).unwrap();
    assert!(
        fake_console
            .commands()
            .contains(&"gsm data roaming".to_string())
    );
    assert!(markers_of(&h, &id).is_empty());

    net(
        &h,
        &id,
        NetCommand::Delay(NetDelay::MinMax { min: 40, max: 100 }),
    );
    answer(&mut h, &id).unwrap();
    assert!(
        fake_console
            .commands()
            .contains(&"network delay 40:100".to_string()),
        "{:?}",
        fake_console.commands()
    );
    // The marker is sent before the reply: it is in `seen` already.
    assert_eq!(markers_of(&h, &id), [MarkerKind::NetDelay]);

    net(
        &h,
        &id,
        NetCommand::Speed(NetSpeed::Preset(SpeedPreset::Lte)),
    );
    answer(&mut h, &id).unwrap();
    assert!(
        fake_console
            .commands()
            .contains(&"network speed lte".to_string())
    );
    assert_eq!(
        markers_of(&h, &id),
        [MarkerKind::NetDelay, MarkerKind::NetSpeed]
    );

    // Out of range: refused before the console, and no marker.
    let lines = fake_console.commands().len();
    net(
        &h,
        &id,
        NetCommand::Delay(NetDelay::MinMax { min: 100, max: 40 }),
    );
    let (cmd, refused) = answer_naming(&mut h, &id);
    assert_eq!(
        cmd,
        NetCommand::Delay(NetDelay::MinMax { min: 100, max: 40 })
    );
    assert!(refused.is_err());
    h.drain(Duration::from_millis(200));
    assert_eq!(fake_console.commands().len(), lines);
    assert_eq!(markers_of(&h, &id).len(), 2);
    h.quit(true);
}

/// Whether adb got `line` as one device command line.
fn ran(a: &Attached, line: &str) -> bool {
    argv(&a.h.adb_log).iter().any(|l| l == line)
}

#[test]
fn doze_and_standby_run_mark_and_reads_add_none() {
    let mut a = Attached::new(&[
        AdbRule::ok("*\"'am' 'get-inactive' 'com.a'\"*", AM_GET_INACTIVE_IDLE),
        AdbRule::ok("*\"'am' 'set-inactive' 'com.broken' \"*", "").exit(255),
        AdbRule::ok(
            "*\"'dumpsys' 'deviceidle' 'force-idle'\"*",
            "Now forced in to deep idle mode\n",
        ),
    ]);
    let id = a.id.clone();

    // A read adds no marker.
    net(&a.h, &id, NetCommand::GetInactive("com.a".into()));
    let reply = answer(&mut a.h, &id).unwrap();
    assert_eq!(parse_inactive(&reply), Some(true));
    assert!(ran(&a, "'am' 'get-inactive' 'com.a'"));
    a.h.drain(Duration::from_millis(200));
    assert!(markers_of(&a.h, &id).is_empty());

    // A failed set adds none either.
    net(
        &a.h,
        &id,
        NetCommand::SetInactive {
            package: "com.broken".into(),
            inactive: false,
        },
    );
    assert!(answer(&mut a.h, &id).is_err());
    a.h.drain(Duration::from_millis(200));
    assert!(markers_of(&a.h, &id).is_empty());

    // A bad package reaches nothing.
    net(
        &a.h,
        &id,
        NetCommand::SetInactive {
            package: "com.a;reboot".into(),
            inactive: true,
        },
    );
    assert!(answer(&mut a.h, &id).is_err());
    assert!(!argv(&a.h.adb_log).iter().any(|l| l.contains("reboot")));

    net(&a.h, &id, NetCommand::EnterDoze);
    assert_eq!(
        answer(&mut a.h, &id).unwrap(),
        "Now forced in to deep idle mode"
    );
    net(
        &a.h,
        &id,
        NetCommand::SetInactive {
            package: "com.a".into(),
            inactive: true,
        },
    );
    answer(&mut a.h, &id).unwrap();
    net(&a.h, &id, NetCommand::LeaveDoze);
    answer(&mut a.h, &id).unwrap();
    assert_eq!(
        markers_of(&a.h, &id),
        [
            MarkerKind::DozeOn,
            MarkerKind::StandbyOn("com.a".into()),
            MarkerKind::DozeOff,
        ]
    );
    // Each command is one quoted line, in order.
    let lines = argv(&a.h.adb_log);
    let mut at = 0;
    for want in [
        "'dumpsys' 'deviceidle' 'force-idle'",
        "'dumpsys' 'battery' 'unplug'",
        "'am' 'set-inactive' 'com.a' 'true'",
        "'dumpsys' 'deviceidle' 'unforce'",
        "'dumpsys' 'battery' 'reset'",
    ] {
        let found = lines[at..]
            .iter()
            .position(|l| l == want)
            .unwrap_or_else(|| panic!("{want} after line {at} in {lines:#?}"));
        at += found + 1;
    }
    a.end();
}

#[test]
fn long_first_reply_still_runs_every_command_and_caps_the_text() {
    // Leave Doze's first command answers with more than the reply cap.
    let long = "x".repeat(100) + "\n";
    let mut a = Attached::new(&[AdbRule::ok(
        "*\"'dumpsys' 'deviceidle' 'unforce'\"*",
        &long.repeat(MAX_NET_REPLY / 100 + 100),
    )]);
    let id = a.id.clone();
    net(&a.h, &id, NetCommand::LeaveDoze);
    let reply = answer(&mut a.h, &id).unwrap();
    assert!(reply.len() <= MAX_NET_REPLY, "{}", reply.len());
    assert!(reply.len() > MAX_NET_REPLY - 200, "{}", reply.len());
    // The second command ran all the same, and then the marker.
    assert!(
        argv(&a.h.adb_log)
            .iter()
            .any(|l| l == "'dumpsys' 'battery' 'reset'"),
        "battery reset was skipped"
    );
    assert_eq!(markers_of(&a.h, &id), [MarkerKind::DozeOff]);
    a.end();
}
