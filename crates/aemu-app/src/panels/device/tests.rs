//! The Device tab's tests: its groups, fields, replies and saved choices.

use super::testing::{click, draw, nets, running_with, sims};
use super::*;
use aemu_core::{
    NOTE_WIFI, NetDelay, NetSpeed, PhoneOp, PhoneResult, RoutePoint, SavedPoint, SpeedPreset,
};

fn point(lat: f64, lon: f64, time_ms: Option<i64>) -> RoutePoint {
    RoutePoint {
        lat,
        lon,
        ele: None,
        time_ms,
    }
}

#[test]
fn groups_closed_except_location_by_default() {
    let tab = DeviceTab::default();
    for g in Group::ALL {
        assert_eq!(tab.is_open(g), g == Group::Location, "{g:?}");
    }
    assert_eq!(tab.ui_state().open, vec!["location"]);
    let mut tab = DeviceTab {
        running: true,
        ..DeviceTab::default()
    };
    let (texts, out) = draw(&egui::Context::default(), &mut tab);
    assert!(texts.iter().any(|t| t == "Latitude"), "{texts:?}");
    assert!(texts.iter().any(|t| t == "Battery and power"));
    assert!(!texts.iter().any(|t| t == "Send SMS"));
    assert!(!texts.iter().any(|t| t == "Touch sensor"));
    // Screen (F14) is listed, closed.
    assert!(texts.iter().any(|t| t == "Screen"));
    assert!(!texts.iter().any(|t| t == screen::INSPECT));
    assert!(out.is_empty());

    // A click on a group's header opens it, and that is kept.
    let ctx = egui::Context::default();
    click(&ctx, &mut tab, "Phone");
    assert!(tab.is_open(Group::Phone));
    assert_eq!(tab.ui_state().open, vec!["location", "phone"]);
    let mut back = DeviceTab::default();
    back.restore_ui(&tab.ui_state());
    assert!(back.is_open(Group::Phone) && back.is_open(Group::Location));
}

#[test]
fn tab_disabled_while_device_not_running_with_reason() {
    let ctx = egui::Context::default();
    let mut tab = DeviceTab::default();
    tab.location.lat = "59.3".into();
    tab.location.lon = "18.0".into();
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == NOT_RUNNING), "{texts:?}");
    let out = click(&ctx, &mut tab, "Set location");
    assert!(out.is_empty(), "{out:?}");
    // Running: the same click sends.
    tab.running = true;
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(!texts.iter().any(|t| t == NOT_RUNNING));
    let out = click(&ctx, &mut tab, "Set location");
    assert_eq!(
        sims(&out),
        vec![SimCommand::SetLocation {
            lat: 59.3,
            lon: 18.0,
            alt_m: 0.0
        }]
    );
}

#[test]
fn field_errors_name_their_field_and_disable_send() {
    let ctx = egui::Context::default();
    let mut tab = running_with(Group::Location);
    tab.location.lat = "91".into();
    tab.location.lon = "18".into();
    assert_eq!(tab.location.fix(), Err("Latitude: −90 to 90"));
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(
        texts.iter().any(|t| t == "Latitude: −90 to 90"),
        "{texts:?}"
    );
    assert!(click(&ctx, &mut tab, "Set location").is_empty());
    tab.location.lat = "45".into();
    tab.location.lon = "-181".into();
    assert_eq!(tab.location.fix(), Err("Longitude: −180 to 180"));
    tab.location.lon = "18".into();
    tab.location.alt = "9001".into();
    assert_eq!(tab.location.fix(), Err("Altitude: −500 to 9 000 m"));
    tab.location.alt = "NaN".into();
    assert_eq!(tab.location.fix(), Err("Altitude: −500 to 9 000 m"));

    // The other groups name their fields too.
    tab.phone.number = "12".into();
    assert_eq!(
        tab.phone.availability(PhoneOp::Ring, false),
        Err(phone::NUMBER_ERROR)
    );
    tab.phone.sender = "x;y".into();
    tab.phone.text = "hi".into();
    assert_eq!(tab.phone.sms_availability(false), Err(phone::SENDER_ERROR));
    tab.phone.sender = "BANK".into();
    tab.phone.text = "a".repeat(1_601);
    assert_eq!(tab.phone.sms_availability(false), Err(phone::TEXT_ERROR));
    tab.sensors.ambient[0] = "120".into();
    assert_eq!(
        tab.sensors.ambient_value(0),
        Err("Temperature: −273.1 to 100 °C")
    );
    tab.sensors.rotation[2] = "181".into();
    assert_eq!(tab.sensors.rotation_values(), Err(sensors::ROTATION_ERROR));
    tab.network.speed = network::Choice::Custom;
    tab.network.up = "0".into();
    assert_eq!(tab.network.speed_value(), Err(network::UP_ERROR));
    tab.network.up = "10".into();
    tab.network.down = "2000000".into();
    assert_eq!(tab.network.speed_value(), Err(network::DOWN_ERROR));
    tab.network.delay = network::Choice::Custom;
    tab.network.min = "100".into();
    tab.network.max = "40".into();
    assert_eq!(tab.network.delay_value(), Err(network::ORDER_ERROR));
    tab.network.max = "100".into();
    assert_eq!(
        tab.network.delay_value(),
        Ok(NetDelay::MinMax { min: 100, max: 100 })
    );
}

#[test]
fn phone_buttons_follow_last_reply() {
    let ctx = egui::Context::default();
    let mut tab = running_with(Group::Phone);
    tab.phone.number = "+15551234".into();
    let fits = |tab: &DeviceTab, op| tab.phone.availability(op, false).is_ok();
    // No call: only Ring.
    assert!(fits(&tab, PhoneOp::Ring));
    for op in [
        PhoneOp::Answer,
        PhoneOp::Hold,
        PhoneOp::End,
        PhoneOp::RejectBusy,
    ] {
        assert!(!fits(&tab, op), "{op:?}");
    }
    let out = click(&ctx, &mut tab, "Ring");
    assert_eq!(
        sims(&out),
        vec![SimCommand::Phone {
            op: PhoneOp::Ring,
            number: "+15551234".into()
        }]
    );
    // While it waits, nothing else is sent, and the reason shows.
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == WAITING), "{texts:?}");
    tab.apply_sim(SimUpdate::PhoneReply(PhoneResult::Ok));
    tab.apply_sim(SimUpdate::Done(SimCommandKind::Phone));
    // Ringing: Answer, Hold, End and Busy; Resume needs a held call.
    for op in [
        PhoneOp::Answer,
        PhoneOp::Hold,
        PhoneOp::End,
        PhoneOp::RejectBusy,
    ] {
        assert!(fits(&tab, op), "{op:?}");
    }
    assert!(!fits(&tab, PhoneOp::Resume));
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == "Ringing."), "{texts:?}");
    assert!(
        texts
            .iter()
            .any(|t| t == phone::call_line(phone::CallState::Ringing))
    );

    let out = click(&ctx, &mut tab, "Answer");
    assert!(matches!(
        sims(&out).as_slice(),
        [SimCommand::Phone {
            op: PhoneOp::Answer,
            ..
        }]
    ));
    // The emulator says no: its fixed text shows as small text, and the
    // call's state is no longer known (every action offered).
    tab.apply_sim(SimUpdate::PhoneReply(PhoneResult::InvalidAction));
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(
        texts.iter().any(|t| t == "No call in that state"),
        "{texts:?}"
    );
    assert!(
        !texts.iter().any(|t| t == WAITING),
        "no Done follows a refusal"
    );
    for op in [PhoneOp::Answer, PhoneOp::Resume, PhoneOp::End] {
        assert!(fits(&tab, op), "{op:?}");
    }
    // A stop forgets the call.
    tab.device_stopped();
    assert!(!fits(&tab, PhoneOp::End));
}

#[test]
fn saved_points_capped_at_50_and_names_1_to_60() {
    let mut tab = running_with(Group::Location);
    tab.location.lat = "59.3".into();
    tab.location.lon = "18.0".into();
    tab.location.point_name = String::new();
    assert_eq!(
        tab.location.can_save_point().map(|_| ()),
        Err(location::NAME_ERROR)
    );
    tab.location.point_name = "x".repeat(61);
    assert_eq!(
        tab.location.can_save_point().map(|_| ()),
        Err(location::NAME_ERROR)
    );
    tab.location.point_name = "é".repeat(60);
    assert!(tab.location.save_point());
    for i in 1..50 {
        tab.location.point_name = format!("P{i}");
        assert!(tab.location.save_point(), "{i}");
    }
    assert_eq!(tab.location.points.len(), 50);
    tab.location.point_name = "One more".into();
    assert_eq!(
        tab.location.can_save_point().map(|_| ()),
        Err(location::POINTS_FULL)
    );
    assert!(!tab.location.save_point());
    let (texts, _) = draw(&egui::Context::default(), &mut tab);
    assert!(texts.iter().any(|t| t == location::POINTS_FULL));
    assert_eq!(tab.ui_state().points.len(), 50);
    // A saved point sets the location when it is used.
    let mut tab = running_with(Group::Location);
    tab.location.points = vec![SavedPoint {
        name: "Office".into(),
        lat: 1.5,
        lon: 2.5,
        alt_m: 3.0,
    }];
    let out = click(&egui::Context::default(), &mut tab, "Go to");
    assert_eq!(
        sims(&out),
        vec![SimCommand::SetLocation {
            lat: 1.5,
            lon: 2.5,
            alt_m: 3.0
        }]
    );
}

#[test]
fn last_10_senders_kept_sms_text_never() {
    let typed = "Your one-time code is 918273";
    let mut tab = running_with(Group::Phone);
    tab.phone.text = typed.into();
    let ctx = egui::Context::default();
    for i in 0..12 {
        tab.phone.sender = format!("BANK{i}");
        let out = click(&ctx, &mut tab, "Send SMS");
        assert_eq!(sims(&out).len(), 1, "{i}");
        tab.apply_sim(SimUpdate::PhoneReply(PhoneResult::Ok));
        tab.apply_sim(SimUpdate::Done(SimCommandKind::Sms));
    }
    let state = tab.ui_state();
    assert_eq!(state.senders.len(), 10);
    assert_eq!(state.senders[0], "BANK11");
    assert_eq!(state.senders[9], "BANK2");
    // Written through the store: the senders are there, the text never.
    let dir = tempfile::tempdir().unwrap();
    let store = aemu_core::UiStateStore::new(dir.path());
    let tools = crate::panels::Tools {
        device: tab,
        ..Default::default()
    };
    store.save("Pixel_9", &tools.ui_state()).unwrap();
    let file = std::fs::read_to_string(dir.path().join("ui").join("Pixel_9.json")).unwrap();
    assert!(file.contains("BANK11"), "{file}");
    for part in [typed, "918273", "one-time"] {
        assert!(!file.contains(part), "{part} in {file}");
    }
    // Nor in the tab's Debug.
    let shown = format!("{:?}", tools.device);
    assert!(
        !shown.contains("918273") && !shown.contains("BANK11"),
        "{shown}"
    );
    // A failed send keeps no sender.
    let mut tab = running_with(Group::Phone);
    tab.phone.text = "x".into();
    tab.phone.sender = "NEW".into();
    click(&ctx, &mut tab, "Send SMS");
    tab.apply_sim(SimUpdate::PhoneReply(PhoneResult::RadioOff));
    assert!(tab.ui_state().senders.is_empty());
}

#[test]
fn posture_hidden_with_no_hinge_note() {
    let ctx = egui::Context::default();
    let mut tab = running_with(Group::Sensors);
    // Opening the group asks for the hinge once.
    let (texts, out) = draw(&ctx, &mut tab);
    assert_eq!(sims(&out), vec![SimCommand::ProbeHinge]);
    assert!(!texts.iter().any(|t| t == "Posture"));
    let (_, out) = draw(&ctx, &mut tab);
    assert!(out.is_empty(), "asked once: {out:?}");
    tab.apply_sim(SimUpdate::HingePresent(false));
    let (texts, out) = draw(&ctx, &mut tab);
    assert!(out.is_empty());
    assert!(texts.iter().any(|t| t == sensors::NO_HINGE), "{texts:?}");
    assert_eq!(sensors::NO_HINGE, "This device has no hinge.");
    assert!(!texts.iter().any(|t| t == "Posture" || t == "Tent"));
    tab.apply_sim(SimUpdate::HingePresent(true));
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == "Posture"));
    assert!(!texts.iter().any(|t| t == sensors::NO_HINGE));
    let out = click(&ctx, &mut tab, "Tent");
    assert_eq!(
        sims(&out),
        vec![SimCommand::SetPosture(aemu_core::Posture::Tent)]
    );
    // The next run asks again.
    tab.device_stopped();
    assert_eq!(tab.sensors.hinge, None);
}

#[test]
fn fingerprint_note_names_enrolment() {
    let note = sensors::enrol_note(3);
    assert!(note.contains("Settings › Security › Fingerprint"), "{note}");
    assert!(
        note.contains("Finger 3") && note.contains("finger 3"),
        "{note}"
    );
    let ctx = egui::Context::default();
    let mut tab = running_with(Group::Biometrics);
    tab.biometrics.finger = 3;
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.contains(&note), "{texts:?}");
    let out = click(&ctx, &mut tab, "Touch sensor");
    assert_eq!(sims(&out), vec![SimCommand::Fingerprint(3)]);
}

#[test]
fn network_group_always_shows_wifi_note() {
    let ctx = egui::Context::default();
    for running in [true, false] {
        let mut tab = running_with(Group::Network);
        tab.running = running;
        let (texts, _) = draw(&ctx, &mut tab);
        assert!(texts.iter().any(|t| t == NOTE_WIFI), "{running} {texts:?}");
    }
    let mut tab = running_with(Group::Network);
    tab.network.speed = network::Choice::Preset(SpeedPreset::Lte);
    let out = click(&ctx, &mut tab, "Set speed");
    assert_eq!(
        nets(&out),
        vec![NetCommand::Speed(NetSpeed::Preset(SpeedPreset::Lte))]
    );
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == NOTE_WIFI));
    assert!(texts.iter().any(|t| t == WAITING));
    tab.apply_net(
        NetCommand::Speed(NetSpeed::Preset(SpeedPreset::Lte)),
        Ok(String::new()),
    );
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == "Speed set."), "{texts:?}");
    assert!(!texts.iter().any(|t| t == WAITING));
    // A refusal shows in its group.
    tab.apply_net(
        NetCommand::Status,
        Err(UserError {
            title: "Couldn't change the network".into(),
            next_step: "Try again in a moment.".into(),
            details: String::new(),
        }),
    );
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(
        texts
            .iter()
            .any(|t| t == "Couldn't change the network Try again in a moment."),
        "{texts:?}"
    );
}

#[test]
fn route_list_marks_current_point() {
    let mut tab = running_with(Group::Location);
    let tracks = vec![
        aemu_core::Track {
            name: "Morning \u{202e}run\u{7}".into(),
            points: vec![
                point(59.0, 18.0, None),
                point(59.1, 18.1, None),
                point(59.2, 18.2, None),
            ],
        },
        aemu_core::Track {
            name: String::new(),
            points: vec![point(1.0, 2.0, None)],
        },
    ];
    tab.location.route_opened("walk.gpx", Ok(tracks));
    let route = tab.location.route.as_ref().unwrap();
    // Track names are file text: shown plain.
    assert!(!route.names[0].contains('\u{202e}') && !route.names[0].contains('\u{7}'));
    assert!(route.names[0].starts_with("Morning"));
    assert_eq!(route.names[1], "Track 2");
    let ctx = egui::Context::default();
    let out = click(&ctx, &mut tab, "Play");
    assert!(matches!(
        sims(&out).as_slice(),
        [SimCommand::PlayRoute(plan)] if plan.points.len() == 3 && plan.kmh == 50.0
    ));
    tab.apply_sim(SimUpdate::Done(SimCommandKind::PlayRoute));
    tab.apply_sim(SimUpdate::RouteAt {
        index: 1,
        playing: true,
    });
    let route = tab.location.route.as_ref().unwrap();
    assert_eq!(route.state, location::RouteState::Playing);
    let points = route.points();
    let rows: Vec<_> = (0..3)
        .map(|i| location::route_row(points, i, route.at).unwrap())
        .collect();
    assert_eq!(
        rows.iter().map(|r| r.current).collect::<Vec<_>>(),
        [false, true, false]
    );
    assert!(rows[1].text.starts_with('▶'), "{:?}", rows[1]);
    assert!(rows[1].text.contains("59.100000"), "{:?}", rows[1]);
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t.starts_with('▶')), "{texts:?}");
    // Pause, then the route ends: stopped.
    let out = click(&ctx, &mut tab, "Pause");
    assert_eq!(sims(&out), vec![SimCommand::PauseRoute]);
    tab.apply_sim(SimUpdate::RouteAt {
        index: 1,
        playing: false,
    });
    tab.apply_sim(SimUpdate::Done(SimCommandKind::PauseRoute));
    assert_eq!(
        tab.location.route.as_ref().unwrap().state,
        location::RouteState::Paused
    );
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == "Resume"));
    // A refused file says why.
    tab.location
        .route_opened("x.kmz", Err(aemu_core::RouteError::Kmz));
    assert_eq!(
        tab.location.route_note.as_ref().map(|n| n.text.as_str()),
        Some("Unzip the .kmz and open the .kml inside.")
    );
}

#[test]
fn battery_change_sends_the_whole_state_and_reset_waits_for_a_baseline() {
    let mut tab = running_with(Group::Power);
    assert_eq!(
        tab.power.reset_availability(false),
        Err(power::NOTHING_TO_RESET)
    );
    let (texts, _) = draw(&egui::Context::default(), &mut tab);
    assert!(texts.iter().any(|t| t == power::NOTHING_TO_RESET));
    let baseline = aemu_core::BatteryState {
        level: 42,
        ..tab.power.state
    };
    tab.apply_sim(SimUpdate::BatteryBaseline(baseline));
    assert_eq!(tab.power.reset_availability(false), Ok(()));
    let out = click(&egui::Context::default(), &mut tab, "Reset battery");
    assert_eq!(sims(&out), vec![SimCommand::ResetBattery]);
    tab.apply_sim(SimUpdate::Done(SimCommandKind::ResetBattery));
    assert_eq!(tab.power.state.level, 42);
    // Doze goes through the network commands; its answer shows here.
    let out = click(&egui::Context::default(), &mut tab, "Enter Doze");
    assert_eq!(nets(&out), vec![NetCommand::EnterDoze]);
    tab.apply_net(
        NetCommand::EnterDoze,
        Ok("Now forced in to idle mode".into()),
    );
    assert!(
        tab.power
            .doze_note
            .as_ref()
            .unwrap()
            .text
            .starts_with("In Doze.")
    );
    tab.device_stopped();
    assert_eq!(tab.power.baseline, None);
}

#[test]
fn a_failure_lands_in_its_own_group() {
    let mut tab = running_with(Group::Location);
    let e = UserError {
        title: "Couldn't set the location: unavailable".into(),
        next_step: "Try again.".into(),
        details: String::new(),
    };
    tab.apply_sim(SimUpdate::Failed {
        kind: SimCommandKind::SetLocation,
        error: e.clone(),
    });
    assert!(tab.location.note.as_ref().unwrap().bad);
    tab.apply_sim(SimUpdate::Failed {
        kind: SimCommandKind::Fingerprint,
        error: e,
    });
    assert!(tab.biometrics.note.as_ref().unwrap().bad);
    assert_eq!(tab.phone.call_note, None);
}

fn hinge_failed() -> SimUpdate {
    SimUpdate::Failed {
        kind: SimCommandKind::ProbeHinge,
        error: UserError {
            title: "Couldn't ask for the hinge: Unavailable".into(),
            next_step: "Try again.".into(),
            details: String::new(),
        },
    }
}

#[test]
fn failed_hinge_probe_is_not_sent_again_until_asked() {
    let ctx = egui::Context::default();
    let mut tab = running_with(Group::Sensors);
    let (_, out) = draw(&ctx, &mut tab);
    assert_eq!(sims(&out), vec![SimCommand::ProbeHinge]);
    tab.apply_sim(hinge_failed());
    for _ in 0..5 {
        let (texts, out) = draw(&ctx, &mut tab);
        assert!(out.is_empty(), "sent again: {out:?}");
        assert!(texts.iter().any(|t| t == "Check again"), "{texts:?}");
    }
    // The user asks again: one probe.
    let mut all = sims(&click(&ctx, &mut tab, "Check again"));
    all.extend(sims(&draw(&ctx, &mut tab).1));
    assert_eq!(all, vec![SimCommand::ProbeHinge]);
    // After another failure, a new run asks again by itself.
    tab.apply_sim(hinge_failed());
    assert!(draw(&ctx, &mut tab).1.is_empty());
    tab.device_stopped();
    let (_, out) = draw(&ctx, &mut tab);
    assert_eq!(sims(&out), vec![SimCommand::ProbeHinge]);
}

// ---- Screen (F14) ----------------------------------------------------------

const LOGIN: &str = r#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation="0"><node text="" class="android.widget.FrameLayout" bounds="[0,0][1080,2400]" enabled="true"><node text="alice" resource-id="com.example.bank:id/user" class="android.widget.EditText" content-desc="User name" clickable="true" enabled="true" bounds="[64,500][1016,640]" /><node text="hunter2-s3cret" resource-id="com.example.bank:id/password" class="android.widget.EditText" clickable="true" enabled="true" focused="true" password="true" bounds="[100,200][300,600]" /></node></hierarchy>"#;

fn windows() -> Vec<aemu_core::WindowFacts> {
    vec![
        aemu_core::WindowFacts {
            package: Some("com.example.bank".into()),
            secure: Some(true),
            overlay: Some(false),
        },
        aemu_core::WindowFacts {
            package: Some("com.example.overlay".into()),
            secure: Some(false),
            overlay: Some(true),
        },
        aemu_core::WindowFacts::default(),
    ]
}

fn report() -> aemu_core::WindowReport {
    aemu_core::WindowReport {
        windows: windows(),
        overlay_apps: Some(vec!["com.example.overlay".into()]),
        ..aemu_core::WindowReport::default()
    }
}

/// A running tab with Screen open, a dump asked for at a 1000×2000
/// portrait display and answered with [`LOGIN`].
fn inspected() -> DeviceTab {
    let mut tab = running_with(Group::Screen);
    let ctx = egui::Context::default();
    tab.screen.display = (1000, 2000);
    click(&ctx, &mut tab, screen::INSPECT);
    let nodes = aemu_core::parse_ui_tree(LOGIN.as_bytes()).expect("parsed");
    tab.screen.answer(Ok((nodes, report())));
    tab
}

fn inspects(out: &[Command]) -> usize {
    out.iter()
        .filter(|c| {
            matches!(
                c,
                Command::Tool {
                    cmd: ToolCommand::InspectScreen,
                    ..
                }
            )
        })
        .count()
}

#[test]
fn inspect_screen_sends_one_command_and_waits_with_reason() {
    let ctx = egui::Context::default();
    let mut tab = running_with(Group::Screen);
    let (texts, out) = draw(&ctx, &mut tab);
    assert!(
        texts.iter().any(|t| t == aemu_core::INSPECT_NOTE),
        "{texts:?}"
    );
    assert!(out.is_empty());
    let out = click(&ctx, &mut tab, screen::INSPECT);
    assert_eq!((inspects(&out), out.len()), (1, 1), "{out:?}");
    assert!(tab.screen.waiting());
    // Off while it waits, with the reason as text.
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == WAITING), "{texts:?}");
    let out = click(&ctx, &mut tab, screen::INSPECT);
    assert_eq!(inspects(&out), 0);
    // A failure is shown as returned, plain.
    tab.screen
        .answer(Err("ERROR: could not get idle state.\u{1b}[2J".into()));
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("ERROR: could not get idle state.") && !t.contains('\u{1b}')),
        "{texts:?}"
    );
    assert!(!tab.screen.waiting());
}

#[test]
fn password_and_secure_marked() {
    let ctx = egui::Context::default();
    let mut tab = inspected();
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(
        texts
            .iter()
            .any(|t| t == "com.example.bank · Secure (FLAG_SECURE)"),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("EditText") && t.contains("password")),
        "{texts:?}"
    );
    assert!(texts.iter().any(|t| t.starts_with("3 nodes")), "{texts:?}");
}

#[test]
fn overlay_labelled_tapjacking_relevant() {
    let ctx = egui::Context::default();
    let mut tab = inspected();
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(
        texts
            .iter()
            .any(|t| t == "com.example.overlay · Not secure · Overlay (tapjacking relevant)"),
        "{texts:?}"
    );
    // A block that didn't parse says Unknown, never a guess.
    assert!(
        texts
            .iter()
            .any(|t| t == "Unknown package · Secure: Unknown · Overlay: Unknown"),
        "{texts:?}"
    );
}

#[test]
fn text_and_desc_redacted_until_show_secret_text() {
    let ctx = egui::Context::default();
    let mut tab = inspected();
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(!texts.iter().any(|t| t.contains("hunter2")), "{texts:?}");
    assert!(
        texts.iter().any(|t| t.contains(aemu_core::PASSWORD_HIDDEN)),
        "{texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.starts_with("1 node hidden")),
        "{texts:?}"
    );
    // Copy node copies the text as shown: hidden too.
    tab.screen.select(2);
    assert!(
        !tab.screen
            .copy_text()
            .expect("selected")
            .contains("hunter2")
    );
    click(&ctx, &mut tab, crate::panels::highlights::SHOW_SECRET);
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(
        texts.iter().any(|t| t.contains("hunter2-s3cret")),
        "{texts:?}"
    );
    assert!(
        tab.screen
            .copy_text()
            .expect("selected")
            .contains("hunter2")
    );
    // Never saved: the tab's view settings don't hold it.
    let saved = format!("{:?}", tab.ui_state());
    assert!(
        !saved.contains("secret") && !saved.contains("hunter2"),
        "{saved}"
    );
}

#[test]
fn no_input_sent() {
    let ctx = egui::Context::default();
    let mut tab = inspected();
    assert_eq!(tab.screen.outline((1000, 2000)), None);
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(texts.iter().any(|t| t == screen::SELECT_NODE), "{texts:?}");
    let row = texts
        .iter()
        .find(|t| t.starts_with("EditText") && t.contains("password"))
        .expect("the password row")
        .clone();
    // Selecting a node sends nothing to the device: no touch, no key, no
    // command at all.
    let out = click(&ctx, &mut tab, &row);
    assert!(out.is_empty(), "{out:?}");
    assert!(tab.screen.outline((1000, 2000)).is_some());
    let (texts, out) = draw(&ctx, &mut tab);
    assert!(out.is_empty());
    assert!(texts.iter().any(|t| t == screen::COPY_NODE), "{texts:?}");
}

#[test]
fn bounds_mapped_at_every_rotation() {
    let mut tab = inspected();
    tab.screen.select(2);
    // Taken in portrait (1000×2000), bounds [100,200][300,600].
    assert_eq!(tab.screen.outline((1000, 2000)), Some([0.1, 0.1, 0.3, 0.3]));
    // Shown now in landscape: turned a quarter.
    assert_eq!(tab.screen.outline((2000, 1000)), Some([0.1, 0.7, 0.3, 0.9]));
}

#[test]
fn a_device_stop_drops_the_dump_and_a_late_answer() {
    let ctx = egui::Context::default();
    let mut tab = inspected();
    tab.screen.select(1);
    tab.device_stopped();
    assert_eq!(tab.screen.outline((1000, 2000)), None);
    assert!(tab.screen.copy_text().is_none());
    // Asked again, then stopped before the answer: the answer is dropped.
    tab.running = true;
    click(&ctx, &mut tab, screen::INSPECT);
    tab.device_stopped();
    let nodes = aemu_core::parse_ui_tree(LOGIN.as_bytes()).expect("parsed");
    tab.screen.answer(Ok((nodes, report())));
    assert!(tab.screen.copy_text().is_none());
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(!texts.iter().any(|t| t.starts_with("3 nodes")));
}

#[test]
fn hidden_count_is_worked_out_once_per_answer() {
    let ctx = egui::Context::default();
    let mut tab = inspected();
    // Counted when the answer came and kept with the dump; frames read it.
    assert_eq!(tab.screen.hidden_count(), Some(1));
    for _ in 0..3 {
        let (texts, _) = draw(&ctx, &mut tab);
        assert!(texts.iter().any(|t| t.starts_with("1 node hidden")));
    }
    // A new answer counts again.
    click(&ctx, &mut tab, screen::INSPECT);
    tab.screen
        .answer(Ok((vec![], aemu_core::WindowReport::default())));
    assert_eq!(tab.screen.hidden_count(), Some(0));
}

#[test]
fn window_notes_shown_tampered_cut_and_appops() {
    let ctx = egui::Context::default();
    let mut tab = running_with(Group::Screen);
    click(&ctx, &mut tab, screen::INSPECT);
    let nodes = aemu_core::parse_ui_tree(LOGIN.as_bytes()).expect("parsed");
    tab.screen.answer(Ok((
        nodes,
        aemu_core::WindowReport {
            windows: vec![aemu_core::WindowFacts::default(); 2],
            tampered: true,
            cut: Some(aemu_core::WindowCut::Windows(3)),
            overlay_apps: Some(vec!["com.evil.overlay".into()]),
        },
    )));
    let (texts, _) = draw(&ctx, &mut tab);
    assert_eq!(
        texts
            .iter()
            .filter(|t| *t == aemu_core::TAMPERED_NOTE)
            .count(),
        1,
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t == "The window list was cut before its end (3 windows past the limit of 512), so its facts aren't trusted."),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t == "Apps allowed to draw over other apps: com.evil.overlay"),
        "{texts:?}"
    );
    // Every window Unknown.
    assert_eq!(
        texts
            .iter()
            .filter(|t| *t == "Unknown package · Secure: Unknown · Overlay: Unknown")
            .count(),
        2
    );
    // An honest list whose overlay appops doesn't allow: the warning.
    let mut tab = running_with(Group::Screen);
    click(&ctx, &mut tab, screen::INSPECT);
    let mut r = report();
    r.overlay_apps = Some(vec![]);
    tab.screen.answer(Ok((vec![], r)));
    let (texts, _) = draw(&ctx, &mut tab);
    assert!(
        texts
            .iter()
            .any(|t| t
                .starts_with("Warning: the window list shows an overlay from com.example.overlay")),
        "{texts:?}"
    );
}

#[test]
fn screen_group_debug_shows_counts_only() {
    let mut tab = inspected();
    tab.screen.select(2);
    let d = format!("{:?}", tab.screen);
    assert!(!d.contains("hunter2") && !d.contains("bank"), "{d}");
}
