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
async fn a_missing_clipboard_service_is_unsupported() {
    let (port, fake, _task) = start(TOKEN).await;
    fake.fail_clipboard.store(true, Ordering::SeqCst);
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    assert!(matches!(
        c.get_clipboard().await,
        Err(EmuError::ClipboardUnsupported)
    ));
    assert!(matches!(
        c.set_clipboard("x").await,
        Err(EmuError::ClipboardUnsupported)
    ));
}

#[tokio::test]
async fn a_transient_error_is_not_unsupported() {
    let (port, fake, _task) = start(TOKEN).await;
    fake.transient_clipboard_error.store(true, Ordering::SeqCst);
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    for r in [
        c.get_clipboard().await.map(|_| ()),
        c.set_clipboard("x").await,
    ] {
        match r {
            Err(EmuError::Grpc(m)) => assert!(m.starts_with("Unavailable"), "{m}"),
            other => panic!("unexpected: {other:?}"),
        }
    }
}

#[tokio::test]
async fn an_answer_over_1_mib_is_too_large_not_decoded() {
    let (port, fake, _task) = start(TOKEN).await;
    *fake.clipboard.lock().unwrap() = "a".repeat(2 * 1024 * 1024);
    let c = EmulatorClient::connect(port, TOKEN).await.unwrap();
    assert!(matches!(
        c.get_clipboard().await,
        Err(EmuError::ClipboardTooLarge)
    ));
    // Just under the limit still works (and is cut to 64 KiB).
    *fake.clipboard.lock().unwrap() = "a".repeat(1024 * 1024 - 64);
    assert_eq!(
        c.get_clipboard().await.unwrap().len(),
        aemu_emulator::MAX_CLIPBOARD_GET
    );
}
