//! An in-process fake emulator console: checks the auth token, records the
//! command lines it receives and acts on `screenrecord` like the emulator
//! (the recording file is written when the recording stops).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// What the fake writes into a recording when it stops.
pub const FAKE_WEBM: &[u8] = b"\x1a\x45\xdf\xa3fake-webm";

const BANNER: &[u8] = b"Android Console: Authentication required\r\n\
Android Console: type 'auth <auth_token>' to authenticate\r\n\
\r\n\
OK\r\n";

#[derive(Clone, Default)]
pub struct FakeConsole {
    log: Arc<Mutex<Vec<String>>>,
    recording: Arc<Mutex<Option<PathBuf>>>,
    /// When set, `screenrecord stop` fails and nothing is written.
    pub fail_stop: Arc<AtomicBool>,
    /// Milliseconds `screenrecord stop` waits before it is handled, so tests
    /// can make two stops overlap.
    pub stop_delay_ms: Arc<AtomicU64>,
    stops_received: Arc<AtomicUsize>,
    auths: Arc<AtomicUsize>,
}

impl FakeConsole {
    /// The command lines received after authentication, in order.
    pub fn commands(&self) -> Vec<String> {
        self.log.lock().map(|l| l.clone()).unwrap_or_default()
    }

    /// How many `screenrecord stop` lines arrived (counted before any delay).
    pub fn stops_received(&self) -> usize {
        self.stops_received.load(Ordering::SeqCst)
    }

    /// How many `auth ...` lines were received, right or wrong.
    pub fn auth_attempts(&self) -> usize {
        self.auths.load(Ordering::SeqCst)
    }

    fn reply(&self, line: &str) -> &'static [u8] {
        if let Ok(mut l) = self.log.lock() {
            l.push(line.to_string());
        }
        if let Some(path) = line.strip_prefix("screenrecord start ") {
            if let Ok(mut r) = self.recording.lock() {
                *r = Some(PathBuf::from(path));
            }
        } else if line == "screenrecord stop" {
            if self.fail_stop.load(Ordering::SeqCst) {
                return b"KO: recording failed\r\n";
            }
            let path = self.recording.lock().ok().and_then(|mut r| r.take());
            match path {
                Some(p) if std::fs::write(&p, FAKE_WEBM).is_ok() => {}
                _ => return b"KO: not recording\r\n",
            }
        }
        b"OK\r\n"
    }
}

/// Starts the fake on `127.0.0.1:0` (any number of connections); returns its
/// port and the shared state.
pub async fn start(token: &str) -> (u16, FakeConsole, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake console");
    let port = listener.local_addr().expect("local addr").port();
    let fake = FakeConsole::default();
    let auth = format!("auth {token}");
    let state = fake.clone();
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (fake, auth) = (state.clone(), auth.clone());
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut r = BufReader::new(r);
                if w.write_all(BANNER).await.is_err() {
                    return;
                }
                let mut line = String::new();
                if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if line.trim_end().starts_with("auth ") {
                    fake.auths.fetch_add(1, Ordering::SeqCst);
                }
                if line.trim_end() != auth {
                    let _ = w.write_all(b"KO: authentication failed\r\n").await;
                    return;
                }
                if w.write_all(b"OK\r\n").await.is_err() {
                    return;
                }
                loop {
                    line.clear();
                    if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if line.trim_end() == "screenrecord stop" {
                        fake.stops_received.fetch_add(1, Ordering::SeqCst);
                    }
                    let delay = fake.stop_delay_ms.load(Ordering::SeqCst);
                    if delay > 0 && line.trim_end() == "screenrecord stop" {
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    }
                    let reply = fake.reply(line.trim_end());
                    if w.write_all(reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, fake, task)
}
