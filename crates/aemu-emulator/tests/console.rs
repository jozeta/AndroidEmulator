//! Console client against an in-process fake console server.

use aemu_emulator::{ConsoleClient, ConsoleCommand, EmuError, console_token_path};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const BANNER: &[u8] = b"Android Console: Authentication required\r\n\
Android Console: type 'auth <auth_token>' to authenticate\r\n\
Android Console: you can find your <auth_token> in\r\n\
'/home/u/.emulator_console_auth_token'\r\n\
\r\n\
OK\r\n";

/// Accepts one client: banner, expects `auth <token>`, then answers each line
/// with the next scripted reply. Returns the lines it received.
async fn serve(
    token: &'static str,
    replies: Vec<&'static [u8]>,
) -> (u16, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (r, mut w) = sock.into_split();
        let mut r = BufReader::new(r);
        let mut seen = Vec::new();
        w.write_all(BANNER).await.unwrap();
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        seen.push(line.trim_end().to_string());
        if line.trim_end() == format!("auth {token}") {
            w.write_all(b"OK\r\n").await.unwrap();
        } else {
            w.write_all(b"KO: authentication failed\r\n").await.unwrap();
            return seen;
        }
        for reply in replies {
            line.clear();
            if r.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            seen.push(line.trim_end().to_string());
            w.write_all(reply).await.unwrap();
        }
        // Hold the connection open until the client goes away.
        let mut rest = Vec::new();
        let _ = r.read_to_end(&mut rest).await;
        seen
    });
    (port, task)
}

#[tokio::test]
async fn console_auth_and_command() {
    let (port, server) = serve("s3cret", vec![b"OK\r\n"]).await;
    let mut c = ConsoleClient::connect(port, "s3cret").await.unwrap();
    c.start_recording(Path::new("x.webm")).await.unwrap();
    drop(c);
    let seen = server.await.unwrap();
    assert_eq!(seen, vec!["auth s3cret", "screenrecord start x.webm"]);
}

#[tokio::test]
async fn console_returns_body_lines() {
    let (port, server) = serve("t", vec![b"Pixel_8\r\nOK\r\n"]).await;
    let mut c = ConsoleClient::connect(port, "t").await.unwrap();
    let body = c.command(&ConsoleCommand::AvdName).await.unwrap();
    assert_eq!(body, "Pixel_8");
    drop(c);
    server.await.unwrap();
}

#[tokio::test]
async fn console_ko_is_error() {
    let (port, server) = serve("t", vec![b"KO: bad\r\n"]).await;
    let mut c = ConsoleClient::connect(port, "t").await.unwrap();
    match c.stop_recording().await {
        Err(EmuError::Console(m)) => assert_eq!(m, "bad"),
        other => panic!("unexpected: {other:?}"),
    }
    drop(c);
    server.await.unwrap();
}

#[tokio::test]
async fn console_wrong_token_is_rejected() {
    let (port, server) = serve("right", vec![]).await;
    match ConsoleClient::connect(port, "wrong").await {
        Err(EmuError::Console(m)) => assert!(m.contains("authentication failed")),
        other => panic!("unexpected: {other:?}"),
    }
    server.await.unwrap();
}

#[tokio::test]
async fn console_times_out_when_the_server_goes_silent() {
    // No reply scripted: the server reads the command and says nothing.
    let (port, server) = serve("t", vec![b""]).await;
    let mut c = ConsoleClient::connect_with_timeout(port, "t", Duration::from_millis(300))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let r = c.stop_recording().await;
    assert!(matches!(r, Err(EmuError::Deadline)), "{r:?}");
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(c);
    server.await.unwrap();
}

#[tokio::test]
async fn console_caps_response_size() {
    static HUGE: [u8; 200 * 1024] = [b'a'; 200 * 1024];
    let (port, server) = serve("t", vec![&HUGE]).await;
    let mut c = ConsoleClient::connect(port, "t").await.unwrap();
    match c.stop_recording().await {
        Err(EmuError::Console(m)) => assert!(m.contains("too large"), "{m}"),
        other => panic!("unexpected: {other:?}"),
    }
    drop(c);
    server.await.unwrap();
}

#[tokio::test]
async fn console_refuses_injected_newlines() {
    let (port, server) = serve("t", vec![]).await;
    let mut c = ConsoleClient::connect(port, "t").await.unwrap();
    let r = c.start_recording(Path::new("a\nkill")).await;
    assert!(matches!(r, Err(EmuError::InvalidArgument(_))), "{r:?}");
    drop(c);
    // Only the auth line ever reached the server.
    assert_eq!(server.await.unwrap(), vec!["auth t"]);
}

#[tokio::test]
async fn console_token_from_home_file_and_missing_file() {
    let home = tempfile::tempdir().unwrap();
    // Missing file: a clear, typed error.
    match ConsoleClient::connect_with_home(1, home.path()).await {
        Err(EmuError::ConsoleTokenMissing(p)) => {
            assert_eq!(p, console_token_path(home.path()));
        }
        other => panic!("unexpected: {other:?}"),
    }
    std::fs::write(console_token_path(home.path()), "filetoken\n").unwrap();
    let (port, server) = serve("filetoken", vec![b"OK\r\n"]).await;
    let mut c = ConsoleClient::connect_with_home(port, home.path())
        .await
        .unwrap();
    c.stop_recording().await.unwrap();
    drop(c);
    assert_eq!(
        server.await.unwrap(),
        vec!["auth filetoken", "screenrecord stop"]
    );
}

#[tokio::test]
async fn fake_console_records_network_lines() {
    use aemu_emulator::{DelayPreset, GsmState, NetDelay, NetSpeed, SpeedPreset};
    let (port, fake, _task) = aemu_testkit::fake_console::start("ctok").await;
    let mut c = ConsoleClient::connect(port, "ctok").await.unwrap();
    for cmd in [
        ConsoleCommand::NetworkSpeed(NetSpeed::Preset(SpeedPreset::Edge)),
        ConsoleCommand::NetworkSpeed(NetSpeed::UpDown { up: 64, down: 512 }),
        ConsoleCommand::NetworkDelay(NetDelay::Preset(DelayPreset::Umts)),
        ConsoleCommand::NetworkDelay(NetDelay::MinMax { min: 40, max: 100 }),
        ConsoleCommand::GsmData(GsmState::Off),
        ConsoleCommand::GsmVoice(GsmState::Roaming),
        ConsoleCommand::GsmSignal { rssi: 10, ber: 2 },
        ConsoleCommand::GsmSignalProfile(3),
    ] {
        c.command(&cmd).await.unwrap();
    }
    let status = c.command(&ConsoleCommand::NetworkStatus).await.unwrap();
    assert!(status.contains("download speed"), "{status}");
    // A refused value never reaches the console.
    assert!(
        c.command(&ConsoleCommand::GsmSignalProfile(9))
            .await
            .is_err()
    );
    assert_eq!(
        fake.commands(),
        vec![
            "network speed edge",
            "network speed 64:512",
            "network delay umts",
            "network delay 40:100",
            "gsm data off",
            "gsm voice roaming",
            "gsm signal 10 2",
            "gsm signal-profile 3",
            "network status",
        ]
    );
}

#[tokio::test]
async fn console_connect_refused_is_an_error() {
    // Port 1 on loopback is not listening.
    let r = ConsoleClient::connect(1, "t").await;
    assert!(r.is_err());
}
