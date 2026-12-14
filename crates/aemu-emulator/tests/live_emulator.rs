//! Needs a running emulator. Run with
//! `AEMU_LIVE_GRPC_PORT=<port> AEMU_LIVE_GRPC_TOKEN=<token> cargo test -p aemu-emulator -- --ignored`.

use aemu_emulator::EmulatorClient;
use futures::StreamExt;

#[tokio::test]
#[ignore = "needs a running emulator (AEMU_LIVE_GRPC_PORT, AEMU_LIVE_GRPC_TOKEN)"]
async fn live_stream_gets_frames() {
    let port: u16 = std::env::var("AEMU_LIVE_GRPC_PORT")
        .expect("AEMU_LIVE_GRPC_PORT")
        .parse()
        .expect("port number");
    let token = std::env::var("AEMU_LIVE_GRPC_TOKEN").expect("AEMU_LIVE_GRPC_TOKEN");
    let client = EmulatorClient::connect(port, &token)
        .await
        .expect("connect");
    let mut frames = Box::pin(client.stream_screen(360, 640).await.expect("stream"));
    for _ in 0..10 {
        let f = frames.next().await.expect("frame").expect("valid frame");
        assert!(!f.rgb.is_empty());
        assert_eq!(f.rgb.len(), (f.width * f.height * 3) as usize);
    }
}
