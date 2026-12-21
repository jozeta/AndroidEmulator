//! gRPC client against an in-process fake emulator.

use aemu_emulator::pb;
use aemu_emulator::{
    BatteryHealth, BatteryState, BatteryStatus, Charger, EmuError, EmulatorClient, GpsFix,
    KeyPress, Orientation, PhoneOp, PhoneResult, Posture, SensorTarget,
};
use aemu_testkit::fake_grpc::{FAKE_PNG, start};
use futures::StreamExt;

const TOKEN: &str = "tok-123";

#[tokio::test]
async fn stream_skips_malformed_frames_and_sends_the_token() {
    let (port, fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    let frames: Vec<_> = c.stream_screen(4, 2).await.unwrap().collect().await;
    // The fake sends one truncated frame first; it must be dropped.
    assert_eq!(frames.len(), 3);
    for (i, f) in frames.into_iter().enumerate() {
        let f = f.unwrap();
        assert_eq!((f.width, f.height), (4, 2));
        assert_eq!(f.rgb.len(), 4 * 2 * 3);
        assert_eq!(f.seq, i as u32 + 1);
    }
    // RGB888 is format 2.
    assert!(
        fake.calls()
            .contains(&"stream_screenshot format=2 4x2".to_string())
    );
}

#[tokio::test]
async fn client_debug_output_never_contains_the_token() {
    let (port, _fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    for s in [
        format!("{c:?}"),
        format!("{c:#?}"),
        format!("{:?}", Some(&c)),
    ] {
        assert!(!s.contains(TOKEN), "{s}");
    }
}

#[tokio::test]
async fn wrong_token_is_rejected() {
    let (port, _fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, "nope").await.unwrap();
    match c.is_booted().await {
        Err(EmuError::Grpc(m)) => assert!(m.contains("Unauthenticated"), "{m}"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn stream_rejects_bad_sizes_before_calling() {
    let (port, fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    for (w, h) in [(0, 10), (10, 0), (8193, 10), (10, 8193)] {
        assert!(matches!(
            c.stream_screen(w, h).await,
            Err(EmuError::InvalidArgument(_))
        ));
    }
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn status_screenshot_and_input_calls() {
    let (port, fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    assert!(c.is_booted().await.unwrap());
    assert_eq!(c.screenshot_png().await.unwrap(), FAKE_PNG);
    c.send_touch(10, 20, true).await.unwrap();
    c.send_touch(10, 20, false).await.unwrap();
    c.send_key(KeyPress::Back).await.unwrap();
    c.send_text("hi").await.unwrap();
    c.rotate(Orientation::Landscape).await.unwrap();
    c.shutdown().await.unwrap();
    let calls = fake.calls();
    assert!(calls.contains(&"send_touch 10 20 pressure=1024".to_string()));
    assert!(calls.contains(&"send_touch 10 20 pressure=0".to_string()));
    assert!(calls.contains(&"send_key key=\"GoBack\" text=\"\" type=2".to_string()));
    assert!(calls.contains(&"send_key key=\"\" text=\"hi\" type=2".to_string()));
    // ROTATION is physical type 1; Landscape is z = +90 (the emulator's
    // LANDSCAPE skin rotation, matching Android's ROTATION_90).
    assert!(calls.contains(&"set_physical_model target=1 [0.0, 0.0, 90.0]".to_string()));
    // SHUTDOWN is run state 5.
    assert!(calls.contains(&"set_vm_state 5".to_string()));
}

#[tokio::test]
async fn orientation_is_read_from_the_rotation_sensor() {
    let (port, fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    assert_eq!(c.orientation().await.unwrap(), Orientation::Portrait);
    c.rotate(Orientation::Landscape).await.unwrap();
    assert_eq!(c.orientation().await.unwrap(), Orientation::Landscape);
    // Either quarter turn is landscape, either upright or upside down portrait.
    for (z, o) in [
        (-90.0, Orientation::Landscape),
        (270.0, Orientation::Landscape),
        (180.0, Orientation::Portrait),
        (-180.0, Orientation::Portrait),
        (10.0, Orientation::Portrait),
    ] {
        *fake.rotation_z.lock().unwrap() = z;
        assert_eq!(c.orientation().await.unwrap(), o, "z = {z}");
    }
    assert!(
        fake.calls()
            .contains(&"get_physical_model target=1".to_string())
    );
}

#[tokio::test]
async fn snapshots_round_trip_and_report_failures() {
    let (port, _fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    assert!(c.list_snapshots().await.unwrap().is_empty());
    c.save_snapshot("clean").await.unwrap();
    assert_eq!(c.list_snapshots().await.unwrap(), vec!["clean"]);
    c.load_snapshot("clean").await.unwrap();
    assert!(matches!(
        c.load_snapshot("missing").await,
        Err(EmuError::Grpc(m)) if m.contains("no such snapshot")
    ));
    c.delete_snapshot("clean").await.unwrap();
    assert!(c.list_snapshots().await.unwrap().is_empty());
    assert!(matches!(
        c.save_snapshot("bad\nname").await,
        Err(EmuError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn connect_to_a_closed_port_fails() {
    assert!(EmulatorClient::connect(1, TOKEN).await.is_err());
}

#[tokio::test]
async fn token_with_control_characters_is_refused() {
    assert!(matches!(
        EmulatorClient::connect(1, "a\nb").await,
        Err(EmuError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn frames_larger_than_the_default_message_limit_arrive() {
    let (port, _fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    // 1080 x 1400 x 3 = 4.5 MB, over tonic's 4 MiB default.
    let frames: Vec<_> = c.stream_screen(1080, 1400).await.unwrap().collect().await;
    assert_eq!(frames.len(), 3);
    for f in frames {
        assert_eq!(f.unwrap().rgb.len(), 1080 * 1400 * 3);
    }
}

#[tokio::test]
async fn frames_bigger_than_requested_are_dropped() {
    let (port, fake, _task) = start(TOKEN).await;
    fake.oversize
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    let frames: Vec<_> = c.stream_screen(4, 2).await.unwrap().collect().await;
    assert!(frames.is_empty(), "{frames:?}");
}

#[tokio::test]
async fn empty_token_is_refused() {
    assert!(matches!(
        EmulatorClient::connect(1, "").await,
        Err(EmuError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn send_wheel_reaches_the_server() {
    let (port, fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    c.send_wheel(-30, 240).await.unwrap();
    assert_eq!(
        fake.calls(),
        vec!["inject_wheel dx=-30 dy=240 display=0".to_string()]
    );
}

// ---- Device simulation (M7) ----

#[tokio::test]
async fn set_gps_sends_fix_with_8_satellites_not_passive() {
    let (port, fake, _h) = start("t").await;
    let c = EmulatorClient::connect(port, "t").await.unwrap();
    c.set_gps(&GpsFix {
        lat: 59.3293,
        lon: 18.0686,
        alt_m: 0.0,
        speed_mps: 0.0,
        bearing_deg: 0.0,
    })
    .await
    .unwrap();
    assert!(fake.calls().contains(
        &"set_gps lat=59.3293 lon=18.0686 alt=0 speed=0 bearing=0 sats=8 passive=false".into()
    ));
    let kept = fake.gps.lock().unwrap().unwrap();
    assert_eq!((kept.satellites, kept.passive_update), (8, false));
}

#[tokio::test]
async fn set_gps_refuses_out_of_range_fixes_before_calling() {
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    let good = GpsFix {
        lat: 0.0,
        lon: 0.0,
        alt_m: 0.0,
        speed_mps: 0.0,
        bearing_deg: 0.0,
    };
    for bad in [
        GpsFix { lat: 90.5, ..good },
        GpsFix {
            lat: f64::NAN,
            ..good
        },
        GpsFix {
            lon: -180.5,
            ..good
        },
        GpsFix {
            lon: f64::INFINITY,
            ..good
        },
        GpsFix {
            alt_m: -501.0,
            ..good
        },
        GpsFix {
            alt_m: 9_001.0,
            ..good
        },
        GpsFix {
            speed_mps: -1.0,
            ..good
        },
        GpsFix {
            bearing_deg: f64::NAN,
            ..good
        },
        GpsFix {
            bearing_deg: 361.0,
            ..good
        },
    ] {
        assert!(
            matches!(c.set_gps(&bad).await, Err(EmuError::InvalidArgument(_))),
            "{bad:?}"
        );
    }
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
}

#[tokio::test]
async fn phone_response_codes_map_through_fake() {
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    for (code, want) in [
        (0, PhoneResult::Ok),
        (1, PhoneResult::Failed),
        (2, PhoneResult::BadNumber),
        (3, PhoneResult::InvalidAction),
        (4, PhoneResult::Failed),
        (5, PhoneResult::RadioOff),
        // A value the proto doesn't name.
        (42, PhoneResult::Failed),
    ] {
        *fake.phone_response.lock().unwrap() = code;
        assert_eq!(
            c.send_sms("Bank", "code 1234").await.unwrap(),
            want,
            "{code}"
        );
        assert_eq!(
            c.send_phone(PhoneOp::Ring, "+46700000000").await.unwrap(),
            want
        );
        assert_eq!(c.set_phone_number("+46700000001").await.unwrap(), want);
    }
}

#[tokio::test]
async fn sms_records_sender_and_text_lengths_only_in_debug() {
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    c.send_sms("Bank 42", "Your code is 987654").await.unwrap();
    let calls = fake.calls();
    assert_eq!(calls, vec!["send_sms sender_len=7 text_len=19".to_string()]);
    let all = format!("{calls:?}");
    assert!(!all.contains("Bank") && !all.contains("987654"), "{all}");
    // Refusals don't carry the sender or the text either.
    let long_sender = "x".repeat(21);
    let long_text = "y".repeat(1_601);
    for (sender, text) in [
        ("", "hi"),
        (long_sender.as_str(), "hi"),
        ("Bad;sender", "hi"),
        ("Bank", ""),
        ("Bank", long_text.as_str()),
        ("Bank", "secret\0text"),
    ] {
        let err = c.send_sms(sender, text).await.unwrap_err();
        assert!(matches!(err, EmuError::InvalidArgument(_)), "{err:?}");
        let shown = format!("{err:?} {err}");
        assert!(
            !shown.contains("Bad;sender") && !shown.contains("secret"),
            "{shown}"
        );
    }
    // 1 600 characters (not bytes) and a 20-character sender are fine.
    c.send_sms("+46 70 000 00 00 ABC", &"å".repeat(1_600))
        .await
        .unwrap();
    assert_eq!(fake.calls().len(), 2);
}

#[tokio::test]
async fn phone_ops_map_to_proto_operations() {
    use pb::phone_call::Operation;
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    let ops = [
        (PhoneOp::Ring, Operation::InitCall),
        (PhoneOp::Answer, Operation::AcceptCall),
        (PhoneOp::RejectExplicit, Operation::RejectCallExplicit),
        (PhoneOp::RejectBusy, Operation::RejectCallBusy),
        (PhoneOp::End, Operation::DisconnectCall),
        (PhoneOp::Hold, Operation::PlaceCallOnHold),
        (PhoneOp::Resume, Operation::TakeCallOffHold),
    ];
    for (op, _) in ops {
        assert_eq!(c.send_phone(op, "5551234").await.unwrap(), PhoneResult::Ok);
    }
    let want: Vec<String> = ops
        .iter()
        .map(|(_, p)| format!("send_phone op={} number_len=7", *p as i32))
        .collect();
    assert_eq!(fake.calls(), want);
    // Numbers: digits with an optional leading `+`, 3 to 20 characters.
    let long = "1".repeat(21);
    for bad in ["12", "+1", "123-456", "1 23", "+", long.as_str(), "12+3"] {
        assert!(matches!(
            c.send_phone(PhoneOp::Ring, bad).await,
            Err(EmuError::InvalidArgument(_))
        ));
        assert!(matches!(
            c.set_phone_number(bad).await,
            Err(EmuError::InvalidArgument(_))
        ));
    }
    assert_eq!(fake.calls().len(), 7);
}

#[tokio::test]
async fn fingerprint_records_touch_id() {
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    c.send_fingerprint(true, 3).await.unwrap();
    c.send_fingerprint(false, 3).await.unwrap();
    c.send_fingerprint(true, 10).await.unwrap();
    for bad in [0, 11] {
        assert!(matches!(
            c.send_fingerprint(true, bad).await,
            Err(EmuError::InvalidArgument(_))
        ));
    }
    assert_eq!(
        fake.calls(),
        vec![
            "send_fingerprint touching=true id=3".to_string(),
            "send_fingerprint touching=false id=3".to_string(),
            "send_fingerprint touching=true id=10".to_string(),
        ]
    );
}

#[tokio::test]
async fn battery_round_trips_through_fake() {
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    let s = BatteryState {
        has_battery: true,
        present: true,
        charger: Charger::Usb,
        level: 37,
        health: BatteryHealth::Overvoltage,
        status: BatteryStatus::Charging,
    };
    c.set_battery(&s).await.unwrap();
    assert_eq!(c.get_battery().await.unwrap(), s);
    assert!(fake.calls().contains(
        &"set_battery has=true present=true charger=2 level=37 health=3 status=1".to_string()
    ));
    for (charger, health, status) in [
        (Charger::None, BatteryHealth::Good, BatteryStatus::Unknown),
        (
            Charger::Ac,
            BatteryHealth::Failed,
            BatteryStatus::Discharging,
        ),
        (
            Charger::Wireless,
            BatteryHealth::Dead,
            BatteryStatus::NotCharging,
        ),
        (Charger::Usb, BatteryHealth::Overheated, BatteryStatus::Full),
    ] {
        let s = BatteryState {
            has_battery: true,
            present: false,
            charger,
            level: 100,
            health,
            status,
        };
        c.set_battery(&s).await.unwrap();
        assert_eq!(c.get_battery().await.unwrap(), s);
    }
    assert!(matches!(
        c.set_battery(&BatteryState { level: 101, ..s }).await,
        Err(EmuError::InvalidArgument(_))
    ));
    // Values the proto doesn't name are refused, never guessed.
    fake.battery.lock().unwrap().health = 9;
    assert!(matches!(c.get_battery().await, Err(EmuError::Grpc(_))));
    *fake.battery.lock().unwrap() = pb::BatteryState {
        charge_level: 150,
        ..Default::default()
    };
    assert!(matches!(c.get_battery().await, Err(EmuError::Grpc(_))));
}

#[tokio::test]
async fn physical_model_light_and_proximity_recorded() {
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    c.set_physical_model(SensorTarget::Light, &[400.0])
        .await
        .unwrap();
    c.set_physical_model(SensorTarget::Proximity, &[0.0])
        .await
        .unwrap();
    c.set_physical_model(SensorTarget::Rotation, &[10.0, -20.0, 90.0])
        .await
        .unwrap();
    for (t, v) in [
        (SensorTarget::Temperature, 21.5),
        (SensorTarget::Pressure, 1013.25),
        (SensorTarget::Humidity, 40.0),
    ] {
        c.set_physical_model(t, &[v]).await.unwrap();
    }
    let calls = fake.calls();
    for line in [
        "set_physical_model target=5 [400.0]",
        "set_physical_model target=4 [0.0]",
        "set_physical_model target=1 [10.0, -20.0, 90.0]",
        "set_physical_model target=3 [21.5]",
        "set_physical_model target=6 [1013.25]",
        "set_physical_model target=7 [40.0]",
    ] {
        assert!(calls.contains(&line.to_string()), "{line}: {calls:?}");
    }
    assert_eq!(
        c.get_physical_model(SensorTarget::Light).await.unwrap(),
        Some(vec![400.0])
    );
    assert_eq!(
        c.get_physical_model(SensorTarget::Rotation).await.unwrap(),
        Some(vec![10.0, -20.0, 90.0])
    );
    // The orientation reader still sees the fake's ROTATION.
    assert_eq!(*fake.rotation_z.lock().unwrap(), 90.0);
    assert_eq!(c.orientation().await.unwrap(), Orientation::Landscape);
    // Wrong value counts and non-finite values are refused before calling.
    let before = fake.calls().len();
    for (t, v) in [
        (SensorTarget::Light, vec![]),
        (SensorTarget::Light, vec![1.0, 2.0]),
        (SensorTarget::Rotation, vec![1.0]),
        (SensorTarget::Temperature, vec![f32::NAN]),
        (SensorTarget::Rotation, vec![0.0, f32::INFINITY, 0.0]),
    ] {
        assert!(matches!(
            c.set_physical_model(t, &v).await,
            Err(EmuError::InvalidArgument(_))
        ));
    }
    assert_eq!(fake.calls().len(), before);
}

#[tokio::test]
async fn get_physical_model_hinge_absent_is_none() {
    use pb::physical_model_value::{PhysicalType, State};
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    assert_eq!(
        c.get_physical_model(SensorTarget::HingeAngle0)
            .await
            .unwrap(),
        None
    );
    assert!(
        fake.calls()
            .contains(&"get_physical_model target=10".to_string())
    );
    // A hinge the fake knows answers its angle.
    fake.physical.lock().unwrap().insert(
        PhysicalType::HingeAngle0 as i32,
        (State::Ok as i32, vec![180.0]),
    );
    assert_eq!(
        c.get_physical_model(SensorTarget::HingeAngle0)
            .await
            .unwrap(),
        Some(vec![180.0])
    );
    // A disabled sensor is `None` too.
    fake.physical.lock().unwrap().insert(
        PhysicalType::HingeAngle0 as i32,
        (State::Disabled as i32, vec![1.0]),
    );
    assert_eq!(
        c.get_physical_model(SensorTarget::HingeAngle0)
            .await
            .unwrap(),
        None
    );
    // An OK answer with a non-finite value is refused.
    fake.physical.lock().unwrap().insert(
        PhysicalType::Light as i32,
        (State::Ok as i32, vec![f32::NAN]),
    );
    assert!(matches!(
        c.get_physical_model(SensorTarget::Light).await,
        Err(EmuError::Grpc(_))
    ));
}

#[tokio::test]
async fn posture_tent_recorded() {
    let (port, fake, _h) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    c.set_posture(Posture::Tent).await.unwrap();
    for p in [
        Posture::Closed,
        Posture::HalfOpened,
        Posture::Opened,
        Posture::Flipped,
    ] {
        c.set_posture(p).await.unwrap();
    }
    assert_eq!(
        fake.calls(),
        vec![
            "set_posture value=5".to_string(),
            "set_posture value=1".to_string(),
            "set_posture value=2".to_string(),
            "set_posture value=3".to_string(),
            "set_posture value=4".to_string(),
        ]
    );
}
