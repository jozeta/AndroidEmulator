//! Client for the emulator's telnet-style console (`127.0.0.1:<console_port>`).
//!
//! Commands are built from [`ConsoleCommand`], never from free text, so no
//! newline can be injected into the console. Responses are size-limited and
//! every read has a timeout.

use crate::EmuError;
use crate::netcmd::{self, GsmState, NetDelay, NetSpeed};
use crate::secret::Secret;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum response size accepted from the console.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// How long to wait for a console response.
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN_FILE: &str = ".emulator_console_auth_token";

/// Where the emulator keeps its console auth token: `<user_home>/.emulator_console_auth_token`.
pub fn console_token_path(user_home: &Path) -> PathBuf {
    user_home.join(TOKEN_FILE)
}

/// A console command. Arguments are validated before they are rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleCommand {
    /// `screenrecord start <file>`
    ScreenRecordStart(PathBuf),
    /// `screenrecord stop`
    ScreenRecordStop,
    /// `network capture start <file>`: the emulator writes the device's
    /// packets to `file` (libpcap format), ending any capture in progress
    /// (also one started with `-tcpdump`).
    NetworkCaptureStart(PathBuf),
    /// `network capture stop`: ends the capture in progress, if any.
    NetworkCaptureStop,
    /// `avd name`
    AvdName,
    /// `kill`: the emulator exits at once (no clean shutdown).
    Kill,
    /// `network speed <preset | kbps | up:down>`
    NetworkSpeed(NetSpeed),
    /// `network delay <preset | ms | min:max>`
    NetworkDelay(NetDelay),
    /// `network status`: the current speed and delay.
    NetworkStatus,
    /// `gsm data <state>`
    GsmData(GsmState),
    /// `gsm voice <state>`
    GsmVoice(GsmState),
    /// `gsm signal <rssi> <ber>`: rssi 0–31 or 99, ber 0–7 or 99.
    GsmSignal { rssi: u8, ber: u8 },
    /// `gsm signal-profile <0–4>`
    GsmSignalProfile(u8),
}

impl ConsoleCommand {
    /// Renders the command line (without the line terminator).
    pub fn render(&self) -> Result<String, EmuError> {
        match self {
            ConsoleCommand::ScreenRecordStart(path) => {
                Ok(format!("screenrecord start {}", console_path(path)?))
            }
            ConsoleCommand::ScreenRecordStop => Ok("screenrecord stop".into()),
            ConsoleCommand::NetworkCaptureStart(path) => {
                Ok(format!("network capture start {}", console_path(path)?))
            }
            ConsoleCommand::NetworkCaptureStop => Ok("network capture stop".into()),
            ConsoleCommand::AvdName => Ok("avd name".into()),
            ConsoleCommand::Kill => Ok("kill".into()),
            ConsoleCommand::NetworkSpeed(s) => Ok(format!("network speed {}", s.arg()?)),
            ConsoleCommand::NetworkDelay(d) => Ok(format!("network delay {}", d.arg()?)),
            ConsoleCommand::NetworkStatus => Ok("network status".into()),
            ConsoleCommand::GsmData(s) => Ok(format!("gsm data {}", s.word())),
            ConsoleCommand::GsmVoice(s) => Ok(format!("gsm voice {}", s.word())),
            ConsoleCommand::GsmSignal { rssi, ber } => {
                Ok(format!("gsm signal {}", netcmd::signal_args(*rssi, *ber)?))
            }
            ConsoleCommand::GsmSignalProfile(p) => Ok(format!(
                "gsm signal-profile {}",
                netcmd::signal_profile_arg(*p)?
            )),
        }
    }
}

/// A file path as one console argument: UTF-8, not empty, no whitespace
/// (an argument ends at a space) and no control characters (no second
/// command can ride along on a newline).
fn console_path(path: &Path) -> Result<&str, EmuError> {
    let p = path
        .to_str()
        .ok_or_else(|| EmuError::InvalidArgument("recording path is not valid UTF-8".into()))?;
    if p.is_empty() || p.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(EmuError::InvalidArgument(
            "recording path is empty or has whitespace or control characters".into(),
        ));
    }
    Ok(p)
}

/// The fixed part of emulator 37.x's refusal of a path where it wants a
/// bare file name (`KO: <file> must be a bare filename …`).
const BARE_FILENAME_REFUSAL: &str =
    "must be a bare filename (written under the AVD content directory)";

/// Whether the console refused a start because this emulator takes only a
/// bare file name, which it writes under `<avd>.avd/console_out/`.
pub fn bare_name_required(e: &EmuError) -> bool {
    matches!(e, EmuError::Console(msg) if msg.contains(BARE_FILENAME_REFUSAL))
}

/// Parses the text received so far. Returns `None` while the response is not
/// complete (no terminating `OK` / `KO` line yet). `Some(Ok(body))` carries the
/// lines before `OK`; `Some(Err(Console(msg)))` carries the text after `KO: `.
pub fn parse_response(text: &str) -> Option<Result<String, EmuError>> {
    // Only complete lines count; a trailing partial line is still arriving.
    let complete = &text[..text.rfind('\n')? + 1];
    let mut body: Vec<&str> = Vec::new();
    for line in complete.lines() {
        let line = line.trim_end_matches('\r');
        if line == "OK" {
            return Some(Ok(body.join("\n")));
        }
        if line == "KO" {
            return Some(Err(EmuError::Console("command failed".into())));
        }
        if let Some(msg) = line.strip_prefix("KO:") {
            return Some(Err(EmuError::Console(msg.trim().to_string())));
        }
        body.push(line);
    }
    None
}

/// A connected, authenticated console session.
pub struct ConsoleClient {
    stream: TcpStream,
    buf: Vec<u8>,
    timeout: Duration,
}

impl std::fmt::Debug for ConsoleClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleClient").finish_non_exhaustive()
    }
}

impl ConsoleClient {
    /// Connects to `127.0.0.1:<port>` and authenticates with `auth_token`.
    pub async fn connect(port: u16, auth_token: &str) -> Result<Self, EmuError> {
        Self::connect_with_timeout(port, auth_token, RESPONSE_TIMEOUT).await
    }

    /// Like [`connect`](Self::connect) with a custom response timeout.
    pub async fn connect_with_timeout(
        port: u16,
        auth_token: &str,
        timeout: Duration,
    ) -> Result<Self, EmuError> {
        let token = Secret::new(auth_token);
        if token.expose().is_empty() || token.expose().chars().any(char::is_control) {
            return Err(EmuError::InvalidArgument(
                "console token is empty or has control characters".into(),
            ));
        }
        let stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)),
        )
        .await
        .map_err(|_| EmuError::Deadline)?
        .map_err(EmuError::ConsoleIo)?;
        let mut client = ConsoleClient {
            stream,
            buf: Vec::new(),
            timeout,
        };
        // The greeting ends with an `OK` line.
        client.read_response().await?;
        client
            .send_line(&format!("auth {}", token.expose()))
            .await?;
        client.read_response().await?;
        Ok(client)
    }

    /// Reads the token from `<user_home>/.emulator_console_auth_token` and
    /// connects. The file is created by the emulator; it is only read.
    pub async fn connect_with_home(port: u16, user_home: &Path) -> Result<Self, EmuError> {
        let path = console_token_path(user_home);
        let token = tokio::fs::read_to_string(&path)
            .await
            .map_err(|_| EmuError::ConsoleTokenMissing(path))?;
        Self::connect(port, token.trim()).await
    }

    /// Like [`connect_with_home`](Self::connect_with_home) using the current
    /// user's home folder.
    pub async fn connect_default(port: u16) -> Result<Self, EmuError> {
        let home = directories::BaseDirs::new()
            .map(|d| d.home_dir().to_path_buf())
            .ok_or_else(|| EmuError::Connect("cannot determine the home folder".into()))?;
        Self::connect_with_home(port, &home).await
    }

    /// Sends one command and returns the response body (without `OK`).
    pub async fn command(&mut self, cmd: &ConsoleCommand) -> Result<String, EmuError> {
        let line = cmd.render()?;
        self.send_line(&line).await?;
        self.read_response().await
    }

    /// `screenrecord start <file>`
    pub async fn start_recording(&mut self, file: &Path) -> Result<(), EmuError> {
        self.command(&ConsoleCommand::ScreenRecordStart(file.to_path_buf()))
            .await
            .map(|_| ())
    }

    /// `screenrecord stop`
    pub async fn stop_recording(&mut self) -> Result<(), EmuError> {
        self.command(&ConsoleCommand::ScreenRecordStop)
            .await
            .map(|_| ())
    }

    /// `network capture start <file>`
    pub async fn start_capture(&mut self, file: &Path) -> Result<(), EmuError> {
        self.command(&ConsoleCommand::NetworkCaptureStart(file.to_path_buf()))
            .await
            .map(|_| ())
    }

    /// `network capture stop`
    pub async fn stop_capture(&mut self) -> Result<(), EmuError> {
        self.command(&ConsoleCommand::NetworkCaptureStop)
            .await
            .map(|_| ())
    }

    async fn send_line(&mut self, line: &str) -> Result<(), EmuError> {
        let mut data = Vec::with_capacity(line.len() + 2);
        data.extend_from_slice(line.as_bytes());
        data.extend_from_slice(b"\r\n");
        tokio::time::timeout(self.timeout, self.stream.write_all(&data))
            .await
            .map_err(|_| EmuError::Deadline)?
            .map_err(EmuError::ConsoleIo)
    }

    async fn read_response(&mut self) -> Result<String, EmuError> {
        tokio::time::timeout(self.timeout, self.read_response_inner())
            .await
            .map_err(|_| EmuError::Deadline)?
    }

    async fn read_response_inner(&mut self) -> Result<String, EmuError> {
        let mut chunk = [0u8; 4096];
        loop {
            // Untrusted device output: lossy decoding, never executed.
            let text = String::from_utf8_lossy(&self.buf).into_owned();
            if let Some(result) = parse_response(&text) {
                self.buf.clear();
                return result;
            }
            if self.buf.len() >= MAX_RESPONSE_BYTES {
                self.buf.clear();
                return Err(EmuError::Console("response too large".into()));
            }
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(EmuError::ConsoleIo)?;
            if n == 0 {
                return Err(EmuError::Console("console closed the connection".into()));
            }
            let room = MAX_RESPONSE_BYTES.saturating_sub(self.buf.len());
            // Keep at most one byte over the cap so the size check fires.
            self.buf.extend_from_slice(&chunk[..n.min(room + 1)]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_incomplete_is_none() {
        assert!(parse_response("").is_none());
        assert!(parse_response("Android Console: hello\r\n").is_none());
        // `OK` without a line terminator is not complete yet.
        assert!(parse_response("data\r\nOK").is_none());
    }

    #[test]
    fn parse_ok_returns_body() {
        let r = parse_response("line one\r\nline two\r\nOK\r\n")
            .unwrap()
            .unwrap();
        assert_eq!(r, "line one\nline two");
        assert_eq!(parse_response("OK\r\n").unwrap().unwrap(), "");
    }

    #[test]
    fn parse_ko_is_console_error() {
        match parse_response("KO: bad\r\n").unwrap() {
            Err(EmuError::Console(m)) => assert_eq!(m, "bad"),
            other => panic!("unexpected: {other:?}"),
        }
        match parse_response("KO\r\n").unwrap() {
            Err(EmuError::Console(_)) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn ok_inside_a_line_is_not_a_terminator() {
        assert!(parse_response("OKAY then\r\n").is_none());
        assert!(parse_response("not OK\r\n").is_none());
    }

    #[test]
    fn commands_render_and_reject_injection() {
        assert_eq!(
            ConsoleCommand::ScreenRecordStart(PathBuf::from("/tmp/x.webm"))
                .render()
                .unwrap(),
            "screenrecord start /tmp/x.webm"
        );
        assert_eq!(
            ConsoleCommand::ScreenRecordStop.render().unwrap(),
            "screenrecord stop"
        );
        assert_eq!(ConsoleCommand::Kill.render().unwrap(), "kill");
        for bad in [
            "/tmp/x\nkill",
            "/tmp/x\rkill",
            "",
            "/tmp/\0x",
            "/Users/u/Library/Application Support/x.webm",
            "/tmp/a\tb",
        ] {
            let r = ConsoleCommand::ScreenRecordStart(PathBuf::from(bad)).render();
            assert!(matches!(r, Err(EmuError::InvalidArgument(_))), "{bad:?}");
        }
    }

    #[test]
    fn network_capture_renders_and_rejects_bad_paths() {
        assert_eq!(
            ConsoleCommand::NetworkCaptureStart(PathBuf::from("/tmp/aemu-pcap-x/d.pcap"))
                .render()
                .unwrap(),
            "network capture start /tmp/aemu-pcap-x/d.pcap"
        );
        assert_eq!(
            ConsoleCommand::NetworkCaptureStop.render().unwrap(),
            "network capture stop"
        );
        for bad in [
            "/tmp/x\nkill",
            "/tmp/x\rkill",
            "",
            "/tmp/\0x",
            // The app's data folder on macOS: the space is refused; the
            // caller records into a space-free staging folder instead.
            "/Users/u/Library/Application Support/AndroidEmulator/captures/d.pcap",
            "/tmp/a\tb",
        ] {
            let r = ConsoleCommand::NetworkCaptureStart(PathBuf::from(bad)).render();
            assert!(matches!(r, Err(EmuError::InvalidArgument(_))), "{bad:?}");
        }
    }

    #[test]
    fn a_bare_file_name_refusal_is_recognised() {
        // Emulator 37.x, from its binary.
        let ko = parse_response(
            "KO: /tmp/aemu-pcap-x/d.pcap must be a bare filename (written under the AVD \
             content directory); path separators and '..' are not allowed\r\n",
        )
        .unwrap()
        .unwrap_err();
        assert!(bare_name_required(&ko), "{ko:?}");
        for other in [
            EmuError::Console("could not start capture: Permission denied".into()),
            EmuError::Console("bare filename".into()),
            EmuError::Deadline,
        ] {
            assert!(!bare_name_required(&other), "{other:?}");
        }
        // A bare name renders as it is.
        assert_eq!(
            ConsoleCommand::NetworkCaptureStart(PathBuf::from("aemu-0123abcd.pcap"))
                .render()
                .unwrap(),
            "network capture start aemu-0123abcd.pcap"
        );
    }

    #[test]
    fn network_and_gsm_lines_render_from_typed_values_only() {
        use crate::netcmd::{GsmState, NetDelay, NetSpeed, SpeedPreset};
        assert_eq!(
            ConsoleCommand::NetworkSpeed(NetSpeed::Preset(SpeedPreset::Lte))
                .render()
                .unwrap(),
            "network speed lte"
        );
        assert_eq!(
            ConsoleCommand::NetworkSpeed(NetSpeed::UpDown {
                up: 128,
                down: 1024
            })
            .render()
            .unwrap(),
            "network speed 128:1024"
        );
        assert_eq!(
            ConsoleCommand::NetworkDelay(NetDelay::MinMax { min: 40, max: 100 })
                .render()
                .unwrap(),
            "network delay 40:100"
        );
        assert_eq!(
            ConsoleCommand::GsmSignal { rssi: 99, ber: 99 }
                .render()
                .unwrap(),
            "gsm signal 99 99"
        );
        assert!(
            ConsoleCommand::GsmSignal { rssi: 32, ber: 0 }
                .render()
                .is_err()
        );
        assert!(ConsoleCommand::GsmSignalProfile(5).render().is_err());
        assert!(
            ConsoleCommand::NetworkDelay(NetDelay::MinMax { min: 100, max: 40 })
                .render()
                .is_err()
        );
        // The rest of the bounds.
        assert_eq!(
            ConsoleCommand::GsmSignal { rssi: 0, ber: 7 }
                .render()
                .unwrap(),
            "gsm signal 0 7"
        );
        assert_eq!(
            ConsoleCommand::GsmSignal { rssi: 31, ber: 0 }
                .render()
                .unwrap(),
            "gsm signal 31 0"
        );
        for (rssi, ber) in [(98, 0), (100, 0), (0, 8), (0, 98), (0, 255)] {
            assert!(
                ConsoleCommand::GsmSignal { rssi, ber }.render().is_err(),
                "{rssi} {ber}"
            );
        }
        for p in 0..=4 {
            assert_eq!(
                ConsoleCommand::GsmSignalProfile(p).render().unwrap(),
                format!("gsm signal-profile {p}")
            );
        }
        assert_eq!(
            ConsoleCommand::NetworkStatus.render().unwrap(),
            "network status"
        );
        assert_eq!(
            ConsoleCommand::GsmVoice(GsmState::Roaming)
                .render()
                .unwrap(),
            "gsm voice roaming"
        );
    }

    #[test]
    fn token_path_is_in_home() {
        assert_eq!(
            console_token_path(Path::new("/home/u")),
            PathBuf::from("/home/u/.emulator_console_auth_token")
        );
    }
}
