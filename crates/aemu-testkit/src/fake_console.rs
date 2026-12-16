//! An in-process fake emulator console: checks the auth token, records the
//! command lines it receives and acts on `screenrecord` like the emulator
//! (the recording file is written when the recording stops) and on
//! `network capture` (the pcap header is written at the start, one packet
//! at the stop).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// What the fake writes into a recording when it stops.
pub const FAKE_WEBM: &[u8] = b"\x1a\x45\xdf\xa3fake-webm";

/// A little-endian pcap header (Ethernet), as `network capture start`
/// writes it.
pub const FAKE_PCAP_HEADER: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
];

/// One pcap record (an Ethernet frame of 14 zero-filled bytes), appended
/// when the capture stops.
pub const FAKE_PCAP_RECORD: [u8; 30] = [
    1, 0, 0, 0, 0, 0, 0, 0, 14, 0, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

const BANNER: &[u8] = b"Android Console: Authentication required\r\n\
Android Console: type 'auth <auth_token>' to authenticate\r\n\
\r\n\
OK\r\n";

#[derive(Clone, Default)]
pub struct FakeConsole {
    log: Arc<Mutex<Vec<String>>>,
    recording: Arc<Mutex<Option<PathBuf>>>,
    capture: Arc<Mutex<Option<PathBuf>>>,
    /// When set, `network capture start` fails and writes nothing.
    pub fail_capture_start: Arc<AtomicBool>,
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

    /// The file `network capture start` writes now, if any.
    pub fn capture_file(&self) -> Option<PathBuf> {
        self.capture.lock().ok().and_then(|c| c.clone())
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
        } else if let Some(path) = line.strip_prefix("network capture start ") {
            if self.fail_capture_start.load(Ordering::SeqCst) {
                return b"KO: could not start capture: Permission denied\r\n";
            }
            // Like the emulator: the file is opened for writing (truncated),
            // a capture in progress is ended first.
            if std::fs::write(path, FAKE_PCAP_HEADER).is_err() {
                return b"KO: could not start capture: No such file or directory\r\n";
            }
            if let Ok(mut c) = self.capture.lock() {
                *c = Some(PathBuf::from(path));
            }
        } else if line == "network capture stop" {
            // No error when nothing runs, like the emulator.
            if let Some(p) = self.capture.lock().ok().and_then(|mut c| c.take()) {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&p) {
                    let _ = f.write_all(&FAKE_PCAP_RECORD);
                }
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
