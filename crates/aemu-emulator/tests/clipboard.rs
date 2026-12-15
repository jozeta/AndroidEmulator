//! The clipboard calls of the gRPC client against an in-process fake emulator.

use aemu_emulator::{EmuError, EmulatorClient};
use aemu_testkit::fake_grpc::start;
use std::sync::atomic::Ordering;

const TOKEN: &str = "tok-clip";

#[tokio::test]
async fn grpc_clipboard_roundtrip_against_the_fake_server() {
    let (port, fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    assert_eq!(c.get_clipboard().await.unwrap(), "");
    // Quotes, newlines and non-ASCII are text, not syntax: they arrive as sent.
    let text = "it's \"quoted\"\nsecond line; $(not run) \u{e5}\u{e4}\u{f6}";
    c.set_clipboard(text).await.unwrap();
    assert_eq!(c.get_clipboard().await.unwrap(), text);
    assert_eq!(*fake.clipboard.lock().unwrap(), text);
    // The fake logs sizes only.
    let calls = fake.calls().join("\n");
    assert!(!calls.contains("quoted"), "{calls}");
}

#[tokio::test]
async fn set_text_over_4_kib_is_refused() {
    let (port, fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    c.set_clipboard(&"a".repeat(4096)).await.unwrap();
    for bad in ["a".repeat(4097), "nul\0inside".to_string()] {
        assert!(matches!(
            c.set_clipboard(&bad).await,
            Err(EmuError::InvalidArgument(_))
        ));
    }
    // Only the accepted call reached the emulator.
    assert_eq!(fake.calls(), ["set_clipboard len=4096"]);
}

#[tokio::test]
async fn read_text_over_the_cap_is_cut_at_a_character_boundary() {
    let (port, fake, _task) = start(TOKEN).await;
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    // 3-byte characters: 65 536 is not a multiple of 3.
    *fake.clipboard.lock().unwrap() = "\u{20ac}".repeat(30_000);
    let got = c.get_clipboard().await.unwrap();
    assert_eq!(got.len(), 65_535);
    assert!(got.chars().all(|ch| ch == '\u{20ac}'));
}

#[tokio::test]
async fn a_failing_clipboard_service_is_an_error() {
    let (port, fake, _task) = start(TOKEN).await;
    fake.fail_clipboard.store(true, Ordering::SeqCst);
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    assert!(matches!(c.get_clipboard().await, Err(EmuError::Grpc(_))));
    assert!(matches!(c.set_clipboard("x").await, Err(EmuError::Grpc(_))));
}
