//! An in-process fake emulator console: checks the auth token, records the
//! command lines it receives and acts on `screenrecord` like the emulator
//! (the recording file is written when the recording stops) and on
//! `network capture` (the pcap header is written at the start, one packet
//! at the stop). `network` and `gsm` lines are recorded and answered OK;
//! `network status` gets [`FAKE_NETWORK_STATUS`].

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

/// What emulator 37.x answers a start with a path (after `KO: <file> `).
pub const BARE_FILENAME_KO: &str = "must be a bare filename (written under the AVD content \
directory); path separators and '..' are not allowed";

/// What the fake answers `network status` (in the emulator's layout); every
/// other `network speed|delay` and `gsm` line is recorded and answered OK.
pub const FAKE_NETWORK_STATUS: &str = "Current network status:\r\n\
\x20 download speed:   14400 bits/s (1.8 KB/s)\r\n\
\x20 upload speed:     14400 bits/s (1.8 KB/s)\r\n\
\x20 minimum latency:  150 ms\r\n\
\x20 maximum latency:  550 ms\r\n\
OK\r\n";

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
    /// When set, `screenrecord start` and `network capture start` take only
    /// a bare file name, written under `<content dir>/console_out/` (see
    /// [`FakeConsole::bare_names_in`]), like emulator 37.x; a path gets
    /// [`BARE_FILENAME_KO`].
    bare_dir: Arc<Mutex<Option<PathBuf>>>,
    /// When set, `screenrecord stop` fails and nothing is written.
    pub fail_stop: Arc<AtomicBool>,
    /// Milliseconds `screenrecord stop` waits before it is handled, so tests
    /// can make two stops overlap.
    pub stop_delay_ms: Arc<AtomicU64>,
    /// Milliseconds every `network capture start` waits before it is
    /// handled, so a test can act while a start is still pending.
    pub capture_start_delay_ms: Arc<AtomicU64>,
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

    /// From now on, starts take only a bare file name, written under
    /// `<content_dir>/console_out/`.
    pub fn bare_names_in(&self, content_dir: PathBuf) {
        if let Ok(mut d) = self.bare_dir.lock() {
            *d = Some(content_dir);
        }
    }

    /// Where a start writes `arg`, or the console's refusal.
    fn target(&self, arg: &str) -> Result<PathBuf, Vec<u8>> {
        let Some(dir) = self.bare_dir.lock().ok().and_then(|d| d.clone()) else {
            return Ok(PathBuf::from(arg));
        };
        if arg.contains('/') || arg.contains('\\') || arg.contains("..") {
            return Err(format!("KO: {arg} {BARE_FILENAME_KO}\r\n").into_bytes());
        }
        let out = dir.join("console_out");
        let _ = std::fs::create_dir_all(&out);
        Ok(out.join(arg))
    }

    /// How many `auth ...` lines were received, right or wrong.
    pub fn auth_attempts(&self) -> usize {
        self.auths.load(Ordering::SeqCst)
    }

    fn reply(&self, line: &str) -> Vec<u8> {
        if let Ok(mut l) = self.log.lock() {
            l.push(line.to_string());
        }
        if line == "network status" {
            return FAKE_NETWORK_STATUS.as_bytes().to_vec();
        }
        self.answer(line)
            .map(|()| b"OK\r\n".to_vec())
            .unwrap_or_else(|ko| ko)
    }

    fn answer(&self, line: &str) -> Result<(), Vec<u8>> {
        let ko = |text: &str| Err(text.as_bytes().to_vec());
        if let Some(arg) = line.strip_prefix("screenrecord start ") {
            let path = self.target(arg)?;
            if let Ok(mut r) = self.recording.lock() {
                *r = Some(path);
            }
        } else if let Some(arg) = line.strip_prefix("network capture start ") {
            if self.fail_capture_start.load(Ordering::SeqCst) {
                return ko("KO: could not start capture: Permission denied\r\n");
            }
            let path = self.target(arg)?;
            // Like the emulator: the file is opened for writing (truncated),
            // a capture in progress is ended first.
            if std::fs::write(&path, FAKE_PCAP_HEADER).is_err() {
                return ko("KO: could not start capture: No such file or directory\r\n");
            }
            if let Ok(mut c) = self.capture.lock() {
                *c = Some(path);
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
                return ko("KO: recording failed\r\n");
            }
            let path = self.recording.lock().ok().and_then(|mut r| r.take());
            match path {
                Some(p) if std::fs::write(&p, FAKE_WEBM).is_ok() => {}
                _ => return ko("KO: not recording\r\n"),
            }
        }
        Ok(())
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
                    let delay = fake.capture_start_delay_ms.load(Ordering::SeqCst);
                    if delay > 0 && line.starts_with("network capture start ") {
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    }
                    let reply = fake.reply(line.trim_end());
                    if w.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, fake, task)
}
