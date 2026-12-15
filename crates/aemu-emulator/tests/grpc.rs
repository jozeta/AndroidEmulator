//! gRPC client against an in-process fake emulator.

use aemu_emulator::{EmuError, EmulatorClient, KeyPress, Orientation};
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
